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

    from trace_agents import ConstrainedLLMClient, load_model_manifest
    from trace_evidence import WORMStore
    from trace_worker_core.dispatch import dispatch_loop
    from trace_worker_core.durable_activities import DurableActivities
    from trace_worker_core.durable_bridge import DurableBridge
    from trace_worker_core.watcher import is_watch_folder_enabled, run_watch_daemon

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
    llm_url = os.environ.get("TRACE_LLM_BASE_URL", "").strip()
    llm_client: ConstrainedLLMClient | None = None
    if llm_url:
        from typing import Literal

        model_name = os.environ.get("TRACE_LLM_MODEL", "Qwen3-14B").strip()
        raw_backend = os.environ.get("TRACE_LLM_BACKEND", "vllm").strip().lower()
        backend: Literal["llamacpp", "vllm"] = "llamacpp" if raw_backend == "llamacpp" else "vllm"
        manifest_entry = next(
            (m for m in load_model_manifest() if model_name in (m.id, m.name)),
            None,
        )
        pinned_hash = manifest_entry.weights_sha256 if manifest_entry else ""
        if not pinned_hash:
            logger.warning(
                "Local LLM %s has no pinned weights_sha256 in models/manifest.yaml",
                model_name,
            )
        llm_client = ConstrainedLLMClient(
            base_url=llm_url,
            backend=backend,
            model_name=model_name,
            model_hash=pinned_hash or "unpinned-pending",
        )
    watch_task: asyncio.Task[None] | None = None
    watch_stop = asyncio.Event()
    if is_watch_folder_enabled():
        watch_dir = os.environ.get("TRACE_WATCH_DIR", "/var/lib/trace/watch")

        async def _watch_ingest_handler(file_path: object, raw_bytes: bytes) -> None:
            from trace_api.services.ingest_service import ingest_batch_file

            async with sessions() as sess:
                await ingest_batch_file(
                    sess,
                    raw_bytes=raw_bytes,
                    filename=str(getattr(file_path, "name", "watch.csv")),
                    actor="watch-daemon",
                    confirm_schema=True,
                )

        watch_task = asyncio.create_task(
            run_watch_daemon(watch_dir, _watch_ingest_handler, stop_event=watch_stop)
        )

    try:
        bridge = DurableBridge(sessions, nc.jetstream(), key, trusted, store)
        await bridge.subscribe()
        acts = DurableActivities(sessions, bridge, llm_client=llm_client)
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
        watch_stop.set()
        if watch_task is not None:
            watch_task.cancel()
        await nc.drain()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_temporal_worker())


if __name__ == "__main__":
    main()
