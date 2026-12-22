"""Capture identity and integrity checks using actual signed local WORM objects."""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.ext.asyncio import AsyncSession
from trace_api.db.models import Artifact, Capture
from trace_api.routes.evidence import CaptureIntegrityError, capture_index

from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest


@pytest.mark.asyncio
async def test_signed_capture_index_and_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path))
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", key.public_key().public_bytes_raw().hex()
    )
    store = WORMStore()
    url = "https://synthetic.invalid"
    capture = Capture(
        id=uuid4(), job_id=uuid4(), indicator_id=uuid4(), target_url=url, final_url=url
    )
    entries = []
    rows = []
    for profile in ("desktop", "in-mobile"):
        data = store.write_bytes(profile.encode(), ext="png")
        kind = f"screenshot_{profile}_full"
        entries.append(
            EvidenceArtifactEntry(
                artifact_type=kind,
                filename=profile + ".png",
                storage_key=data.storage_key,
                sha256=data.sha256,
                size_bytes=data.size_bytes,
            )
        )
        rows.append(
            Artifact(
                id=uuid4(),
                capture_id=capture.id,
                artifact_type=kind,
                storage_uri=data.storage_uri,
                sha256=data.sha256,
                size_bytes=data.size_bytes,
                quarantine_status="clean",
            )
        )
    signed = build_and_sign_manifest(
        capture_id=capture.id,
        job_id=capture.job_id,
        target_url=url,
        final_url=url,
        artefacts=entries,
        private_key=key,
    )
    manifest = store.write_bytes(signed.model_dump_json().encode(), ext="json")
    man = Artifact(
        id=uuid4(),
        capture_id=capture.id,
        artifact_type="manifest",
        storage_uri=manifest.storage_uri,
        sha256=manifest.sha256,
        size_bytes=manifest.size_bytes,
        quarantine_status="clean",
        ed25519_sig_hex=signed.signature_hex,
    )
    rows.append(man)
    session = AsyncMock(spec=AsyncSession)
    session.scalars.return_value = rows
    receipt = MagicMock()
    receipt.mappings.return_value.first.return_value = None
    session.execute.return_value = receipt
    snap = await capture_index(session, capture)
    assert snap["profiles"] == ["desktop", "mobile"]
    assert snap["manifest_sha256"] == manifest.sha256
    assert {a["sha256"] for a in snap["artifacts"]} == {a.sha256 for a in rows}
    assert all("storage_uri" not in a and "storage_key" not in a for a in snap["artifacts"])
    rows[0].quarantine_status = "quarantined"
    assert not (await capture_index(session, capture))["artifacts"][0]["downloadable"]
    rows[0].quarantine_status = "clean"
    # Even a correctly signed manifest cannot refer to another capture.
    capture.job_id = uuid4()
    with pytest.raises(ValueError, match="identity"):
        await capture_index(session, capture)
    capture.job_id = signed.job_id
    bad = signed.model_copy(update={"signature_hex": "0" * 128})
    other = store.write_bytes(bad.model_dump_json().encode(), ext="json")
    man.storage_uri, man.sha256, man.size_bytes = other.storage_uri, other.sha256, other.size_bytes
    man.ed25519_sig_hex = bad.signature_hex
    with pytest.raises(CaptureIntegrityError):
        await capture_index(session, capture)
    man.storage_uri, man.sha256, man.size_bytes = (
        manifest.storage_uri,
        manifest.sha256,
        manifest.size_bytes,
    )
    man.ed25519_sig_hex = signed.signature_hex
    path = store._resolve_path(rows[0].storage_uri)
    path.chmod(0o644)
    path.write_bytes(b"changed")
    with pytest.raises(CaptureIntegrityError):
        await capture_index(session, capture)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            p.chmod(0o644)
