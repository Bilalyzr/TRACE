"""Unit tests for signed NATS envelopes, WORM storage, and CaptureManifest verification."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import ValidationError

from trace_domain import CollectRequest, EnrichRequest
from trace_evidence import (
    EnvelopeSignatureError,
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    sign_nats_envelope,
    verify_manifest_and_artefacts,
    verify_nats_envelope,
)


def test_nats_envelope_signing_verification_and_tamper_detection() -> None:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    req = CollectRequest.model_validate(
        {"url": "https://example.invalid/login", "egress_profile": "in-mobile", "nav_budget": 5}
    )

    env = sign_nats_envelope(subject="collect.request", model=req, private_key=priv)
    raw = env.model_dump_json().encode("utf-8")

    decoded = verify_nats_envelope(
        raw,
        expected_subject="collect.request",
        schema_cls=CollectRequest,
        trusted_public_keys_hex={pub_hex},
    )
    assert decoded.job_id == req.job_id
    assert decoded.egress_profile == "in-mobile"
    assert decoded.nav_budget == 5

    # Untrusted key rejected
    with pytest.raises(EnvelopeSignatureError, match="Untrusted"):
        verify_nats_envelope(
            raw,
            expected_subject="collect.request",
            schema_cls=CollectRequest,
            trusted_public_keys_hex={"0" * 64},
        )

    # Wrong subject rejected
    with pytest.raises(EnvelopeSignatureError, match="Subject mismatch"):
        verify_nats_envelope(
            raw,
            expected_subject="enrich.request",
            schema_cls=CollectRequest,
            trusted_public_keys_hex={pub_hex},
        )

    # Tampered payload rejected
    tampered = json.loads(raw.decode("utf-8"))
    tampered["payload"]["nav_budget"] = 1
    with pytest.raises(EnvelopeSignatureError, match="Ed25519"):
        verify_nats_envelope(
            json.dumps(tampered).encode("utf-8"),
            expected_subject="collect.request",
            schema_cls=CollectRequest,
            trusted_public_keys_hex={pub_hex},
        )


def test_col12_rejects_extra_fields_on_interzone_requests() -> None:
    with pytest.raises(ValidationError):
        CollectRequest.model_validate(
            {
                "url": "https://scam.example.invalid",
                "egress_profile": "in-mobile",
                "nav_budget": 4,
                "victim_aadhaar": "1234-5678-9012",
            }
        )

    with pytest.raises(ValidationError):
        EnrichRequest.model_validate(
            {
                "domain": "scam.example.invalid",
                "egress_profile": "enclave-default",
                "nav_budget": 1,
                "victim_phone": "+919876543210",
            }
        )


def test_worm_manifest_utc_ist_and_one_byte_tamper_failure(tmp_path: Path) -> None:
    store = WORMStore(tmp_path / "worm")
    priv = Ed25519PrivateKey.generate()

    png_bytes = b"\x89PNG\r\n\x1a\nFAKE_SCREENSHOT_PAYLOAD_0001"
    dom_bytes = b"<html><body>scam</body></html>"

    stored_png = store.write_bytes(png_bytes, namespace="evidence", ext="png")
    stored_dom = store.write_bytes(dom_bytes, namespace="evidence", ext="html")

    # Content-addressed path <root>/<sha256[:2]>/<sha256>.png and read-only permission
    expected_path = (
        tmp_path / "worm" / stored_png.sha256[:2] / f"{stored_png.sha256}.png"
    ).resolve()
    assert stored_png.storage_uri == expected_path.as_uri()
    assert expected_path.exists()
    assert not (expected_path.stat().st_mode & stat.S_IWUSR)

    artefacts = [
        EvidenceArtifactEntry(
            artifact_type="screenshot_in_mobile_full",
            filename="in-mobile_full.png",
            sha256=stored_png.sha256,
            size_bytes=stored_png.size_bytes,
            storage_key=stored_png.storage_key,
        ),
        EvidenceArtifactEntry(
            artifact_type="dom_html",
            filename="dom.html",
            sha256=stored_dom.sha256,
            size_bytes=stored_dom.size_bytes,
            storage_key=stored_dom.storage_key,
        ),
    ]
    manifest = build_and_sign_manifest(
        capture_id=uuid4(),
        job_id=uuid4(),
        target_url="http://scam-range:8099/sites/10-cloaked",
        final_url="http://scam-range:8099/sites/10-cloaked",
        artefacts=artefacts,
        private_key=priv,
        captured_at=datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC),
    )
    assert manifest.captured_at_utc.endswith("+00:00")
    assert manifest.captured_at_ist.endswith("+05:30")

    ok_res = verify_manifest_and_artefacts(manifest, store)
    assert ok_res.valid is True
    assert ok_res.signature_valid is True
    assert ok_res.checked_artefacts == 2
    assert ok_res.broken_artefacts == ()

    # Legal hold flag update persists in sidecar metadata
    store.set_legal_hold(stored_png.storage_key, legal_hold=True, retention_days=1825)
    meta = json.loads(Path(f"{expected_path}.meta.json").read_text(encoding="utf-8"))
    assert meta["legal_hold"] is True
    assert "retention_until" in meta

    # Tamper 1 byte of stored screenshot -> verification MUST fail
    expected_path.chmod(0o644)
    mutated = bytearray(expected_path.read_bytes())
    mutated[-1] ^= 0x01
    expected_path.write_bytes(bytes(mutated))

    fail_res = verify_manifest_and_artefacts(manifest, store)
    assert fail_res.valid is False
    assert fail_res.signature_valid is True
    assert "screenshot_in_mobile_full:in-mobile_full.png" in fail_res.broken_artefacts
