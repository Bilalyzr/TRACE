"""B6 fail-closed controls independent of the disposable service lab."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_evidence.signing import canonical_envelope_bytes
from trace_worker_core.durable_bridge import verify_capture
from trace_worker_core.workflows.worker import run_temporal_worker

from trace_domain import CollectRequest, CollectResult, IndicatorType
from trace_evidence import (
    EnvelopeSignatureError,
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    sign_nats_envelope,
    verify_nats_envelope,
)
from trace_extract import canonicalize_indicator


@pytest.mark.asyncio
async def test_no_local_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in ("TRACE_CORE_ED25519_PRIVATE_KEY_HEX", "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"):
        monkeypatch.setenv(key, Ed25519PrivateKey.generate().private_bytes_raw().hex())
    for key in ("TRACE_DATABASE_URL", "TRACE_TEMPORAL_ADDR", "TRACE_NATS_URL"):
        monkeypatch.setenv(key, "unreachable")
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    with pytest.raises(RuntimeError, match="Object Lock"):
        await run_temporal_worker()


def test_strict_demo_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "http://scam-range.test:8099/sites/14-cluster-a"
    monkeypatch.delenv("TRACE_SYNTHETIC_RANGE", raising=False)
    assert canonicalize_indicator(IndicatorType.URL, url) is None
    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    assert canonicalize_indicator(IndicatorType.URL, url) == url
    assert canonicalize_indicator(IndicatorType.URL, url + "?victim=private") is None


def test_replay_of_authentic_old_job() -> None:
    key = Ed25519PrivateKey.generate()
    req = CollectRequest.model_validate({"url": "https://example.invalid/"})
    env = sign_nats_envelope(subject="collect.request", model=req, private_key=key)
    old = datetime.now(UTC) - timedelta(minutes=10)
    sig = key.sign(canonical_envelope_bytes(env.subject, env.payload, old))
    stale = env.model_copy(update={"signed_at": old, "signature_hex": sig.hex()})
    with pytest.raises(EnvelopeSignatureError, match="replay"):
        verify_nats_envelope(
            stale.model_dump_json(),
            expected_subject=env.subject,
            schema_cls=CollectRequest,
            trusted_public_keys_hex={env.public_key_hex},
        )


def test_missing_artifact_blocks_capture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    store = WORMStore(tmp_path)
    key = Ed25519PrivateKey.generate()
    target = "https://example.invalid/"
    art = EvidenceArtifactEntry(
        artifact_type="dom_html",
        filename="dom.html",
        storage_key="missing",
        sha256="0" * 64,
        size_bytes=1,
    )
    manifest = build_and_sign_manifest(
        capture_id=uuid4(),
        job_id=uuid4(),
        target_url=target,
        final_url=target,
        artefacts=[art],
        private_key=key,
    )
    ref = store.write_bytes(manifest.model_dump_json().encode(), ext="json")
    result = CollectResult.model_validate(
        dict(
            job_id=manifest.job_id,
            url=target,
            final_url=target,
            success=True,
            manifest_uri=ref.storage_key,
            manifest_sha256=ref.sha256,
        )
    )
    with pytest.raises(ValueError, match="invalid capture"):
        verify_capture(store, result, manifest.public_key_hex)
