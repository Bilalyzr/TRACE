"""NATS JetStream worker loop for the Collection Enclave (`worker-enclave`).

Receives Ed25519-signed `collect.request` and `enrich.request` jobs from Core Zone,
validates strict schemas (rejecting extra fields per COL-12), executes bounded
collection/enrichment inside the Enclave, and publishes Ed25519-signed results.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

import nats
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_evidence.signing import EnvelopeSignatureError, sign_nats_envelope

from trace_connectors import load_connectors_overrides
from trace_domain import CollectResult, EnrichResult, FailureCode
from trace_worker_enclave.collector import collect_url
from trace_worker_enclave.enricher import DomainEnricher
from trace_worker_enclave.nats_bridge import decode_collect_request, decode_enrich_request
from trace_worker_enclave.quarantine import QuarantineScanner

logger = logging.getLogger("trace.worker_enclave")


def _load_or_generate_signing_key() -> Ed25519PrivateKey:
    key_hex = os.environ.get("TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX", "").strip()
    if key_hex:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))
    return Ed25519PrivateKey.generate()


def _trusted_core_keys() -> set[str] | None:
    raw = os.environ.get("TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX", "").strip()
    if not raw:
        return None
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


async def process_collect_message(
    raw_bytes: bytes,
    *,
    signing_key: Ed25519PrivateKey,
    trusted_keys: set[str] | None = None,
) -> bytes:
    """Verify collect.request, run passive collector, and return signed collect.result bytes."""
    req = decode_collect_request(raw_bytes, trusted_keys=trusted_keys)
    scanner = QuarantineScanner()
    out = await collect_url(
        str(req.url),
        job_id=req.job_id,
        egress_profile=req.egress_profile,
        quarantine_scanner=scanner,
        signing_key=signing_key,
    )
    manifest_entry = next(a for a in out.artefacts if a.artifact_type == "manifest")
    result = CollectResult(
        job_id=req.job_id,
        url=req.url,
        success=out.failure_code is None,
        http_status=out.http_status,
        failure_code=out.failure_code,
        failure_detail=out.failure_detail,
        final_url=out.final_url,
        title=out.page_flags.get("title"),
        redirect_chain=list(out.redirect_chain),
        manifest_sha256=manifest_entry.sha256,
        manifest_uri=manifest_entry.storage_key,
        artefacts=[a.model_dump(mode="json") for a in out.artefacts],
        page_flags=out.page_flags,
        guardrail_blocks=list(out.guardrail_blocks),
        quarantine_findings=[asdict(q) for q in out.quarantine_findings],
        nav_steps=[],
    )
    env = sign_nats_envelope(subject="collect.result", model=result, private_key=signing_key)
    return env.model_dump_json().encode("utf-8")


async def process_enrich_message(
    raw_bytes: bytes,
    *,
    signing_key: Ed25519PrivateKey,
    trusted_keys: set[str] | None = None,
    enricher: DomainEnricher | None = None,
    enabled_connectors: dict[str, bool] | None = None,
) -> bytes:
    """Verify enrich.request, run domain enrichment, and return signed enrich.result JSON bytes."""
    req = decode_enrich_request(raw_bytes, trusted_keys=trusted_keys)
    eng = enricher or DomainEnricher()
    effective_overrides = (
        enabled_connectors if enabled_connectors is not None else load_connectors_overrides()
    )
    try:
        if isinstance(eng, DomainEnricher):
            bundle = await eng.enrich_domain(req.domain, enabled_connectors=effective_overrides)
        else:
            bundle = await eng.enrich_domain(req.domain)
        result = EnrichResult(
            job_id=req.job_id,
            domain=req.domain,
            success=True,
            failure_code=None,
            observations=list(bundle.observations),
        )
    except Exception:
        result = EnrichResult(
            job_id=req.job_id,
            domain=req.domain,
            success=False,
            failure_code=FailureCode.F99_OTHER,
            observations=[],
        )
    env = sign_nats_envelope(subject="enrich.result", model=result, private_key=signing_key)
    return env.model_dump_json().encode("utf-8")


async def run_enclave_worker() -> None:
    """Connect to NATS JetStream and service `collect.request` and `enrich.request`."""
    nats_url = os.environ.get("TRACE_NATS_URL", "nats://nats:4222")
    if (
        not _trusted_core_keys()
        or not os.getenv("TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX", "").strip()
    ):
        raise RuntimeError("Deployment requires pinned core signers and an enclave signing key")
    signing_key = _load_or_generate_signing_key()
    trusted_keys = _trusted_core_keys()
    if not trusted_keys or not all(len(bytes.fromhex(k)) == 32 for k in trusted_keys):
        raise RuntimeError("Invalid pinned core signer")
    if os.environ.get("TRACE_MITMPROXY_URL") != "http://mitmproxy-guard:8888":
        raise RuntimeError("Approved proxy is required")
    from trace_worker_enclave.enricher import GuardedEnricher

    enricher = GuardedEnricher()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)

    nc = await nats.connect(nats_url)
    js = nc.jetstream()

    async def _on_collect(msg: Any) -> None:
        try:
            payload = await process_collect_message(
                msg.data, signing_key=signing_key, trusted_keys=trusted_keys
            )
            await js.publish("collect.result", payload)
            await msg.ack()
        except (EnvelopeSignatureError, ValueError):
            logger.warning("Rejected invalid collect request")
            await msg.term()
        except Exception as exc:
            logger.error("collect.request failed: %s", type(exc).__name__)
            await msg.nak(delay=5)

    async def _on_enrich(msg: Any) -> None:
        try:
            payload = await process_enrich_message(
                msg.data,
                signing_key=signing_key,
                trusted_keys=trusted_keys,
                enricher=enricher,
            )
            await js.publish("enrich.result", payload)
            await msg.ack()
        except (EnvelopeSignatureError, ValueError):
            logger.warning("Rejected invalid enrich request")
            await msg.term()
        except Exception as exc:
            logger.error("enrich.request failed: %s", type(exc).__name__)
            await msg.nak(delay=5)

    sub_collect = await js.subscribe(
        "collect.request",
        stream="COLLECT_REQUEST",
        queue="enclave_collect",
        cb=_on_collect,
        manual_ack=True,
    )
    sub_enrich = await js.subscribe(
        "enrich.request",
        stream="ENRICH_REQUEST",
        queue="enclave_enrich",
        cb=_on_enrich,
        manual_ack=True,
    )
    logger.info("worker-enclave connected and listening on JetStream")

    try:
        while not stop_event.is_set():
            if nc.is_connected:
                (Path(tempfile.gettempdir()) / "trace-ready").touch()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop_event.wait(), timeout=5)
    finally:
        await sub_collect.unsubscribe()
        await sub_enrich.unsubscribe()
        await nc.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_enclave_worker())


if __name__ == "__main__":
    main()
