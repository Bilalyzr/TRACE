"""Temporal Core Zone worker entrypoint (`trace-core-queue`)."""

from __future__ import annotations

import asyncio
import logging
import os

from temporalio.client import Client
from temporalio.worker import Worker

from trace_worker_core.workflows.workflows import (
    IndicatorWorkflow,
)

TASK_QUEUE = "trace-core-queue"
logger = logging.getLogger("trace.worker_core")


async def run_temporal_worker() -> None:
    import nats
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from trace_api.db.session import get_app_sessionmaker

    from trace_evidence import WORMStore
    from trace_worker_core.dispatch import dispatch_loop
    from trace_worker_core.durable_activities import DurableActivities
    from trace_worker_core.durable_bridge import DurableBridge

    key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(os.environ["TRACE_CORE_ED25519_PRIVATE_KEY_HEX"])
    )
    trusted = {
        v.strip().lower() for v in os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"].split(",")
    }
    if not all(len(bytes.fromhex(v)) == 32 for v in trusted):
        raise ValueError("Invalid enclave signer configuration")
    if not os.environ.get("TRACE_NATS_URL") or not os.environ.get("TRACE_TEMPORAL_ADDR"):
        raise RuntimeError("Missing broker or Temporal address")
    if not os.environ.get("TRACE_DATABASE_URL"):
        raise RuntimeError("Missing database")
    store = WORMStore()
    if not store.remote:
        raise RuntimeError("Production worker requires RGW Object Lock")
    config = await asyncio.to_thread(
        store.remote.client.get_object_lock_configuration, Bucket=store.remote.bucket
    )
    if config["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Mode"] != "COMPLIANCE":
        raise RuntimeError("Compliance retention required")
    sessions = get_app_sessionmaker()
    client = await Client.connect(
        os.environ["TRACE_TEMPORAL_ADDR"],
        namespace=os.getenv("TRACE_TEMPORAL_NAMESPACE", "default"),
    )
    nc = await nats.connect(os.environ["TRACE_NATS_URL"])
    try:
        bridge = DurableBridge(sessions, nc.jetstream(), key, trusted, store)
        await bridge.subscribe()
        acts = DurableActivities(sessions, bridge)
        worker = Worker(
            client,
            task_queue=TASK_QUEUE,
            workflows=[IndicatorWorkflow],
            activities=[
                acts.acquire_verified,
                acts.persist_verified,
                acts.finish_review,
                acts.mark_failed,
            ],
        )
        async with worker:
            await dispatch_loop(sessions, client, lambda: nc.is_connected)
    finally:
        await nc.drain()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_temporal_worker())


if __name__ == "__main__":
    main()
