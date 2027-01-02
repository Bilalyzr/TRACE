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


def inference_client():
    import hashlib
    import re

    from trace_agents import ConstrainedLLMClient, load_model_manifest

    url = os.environ.get("TRACE_LLM_BASE_URL", "").strip()
    if not url:
        return None
    name = os.environ.get("TRACE_LLM_MODEL", "Qwen3-14B").strip()
    if (url, name) == ("http://llama-server-mock:8081", "qwen3-8b-mock"):
        return ConstrainedLLMClient(base_url=url, model_name=name, model_hash="synthetic-mock")
    backend = os.environ.get("TRACE_LLM_BACKEND", "vllm").strip().lower()
    if url.rstrip("/") not in {"http://qwen:8000", "http://llama-server:8081"}:
        raise RuntimeError("Expected a private TRACE inference service")
    entries = [m for m in load_model_manifest() if m.id == name]
    if len(entries) != 1 or backend not in ("vllm", "llamacpp"):
        raise RuntimeError("Unknown or ambiguous inference configuration")
    model = entries[0]
    if (
        model.runtime != backend
        or "extraction_attribution" not in model.task_assignment
        or not re.fullmatch(r"[0-9a-f]{64}", model.weights_sha256)
        or model.weights_sha256 == hashlib.sha256(b"").hexdigest()
        or not re.fullmatch(r"[0-9a-f]{40}", model.revision)
        or any(
            v.strip().lower() in ("", "pending", "unknown", "pending-hardware-profile")
            for v in (
                model.name,
                model.version,
                model.quantization,
                model.license,
                model.tokenizer,
                model.reviewer,
                model.weight_format,
            )
        )
    ):
        raise RuntimeError("Unapproved inference model")
    return ConstrainedLLMClient(
        base_url=url,
        backend="vllm" if backend == "vllm" else "llamacpp",
        model_name=name,
        model_hash=model.weights_sha256,
    )


async def run_temporal_worker() -> None:
    import nats
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from trace_api.db.session import get_app_sessionmaker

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
    await asyncio.to_thread(store.remote.verify_policy)
    llm_client = inference_client()
    sessions = get_app_sessionmaker()
    client = await Client.connect(
        os.environ["TRACE_TEMPORAL_ADDR"],
        namespace=os.getenv("TRACE_TEMPORAL_NAMESPACE", "default"),
    )
    nc = await nats.connect(os.environ["TRACE_NATS_URL"])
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
        # Queue excess work in Temporal before the signed bridge deadline starts.
        limit = os.getenv("TRACE_MAX_CONCURRENT_ACTIVITIES")
        if limit is not None and int(limit) < 1:
            raise ValueError("TRACE_MAX_CONCURRENT_ACTIVITIES must be positive")
        worker = Worker(
            client,
            max_concurrent_activities=int(limit) if limit is not None else None,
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
