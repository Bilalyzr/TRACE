"""Cryptographic Capture Manifests with UTC+IST timestamps, Ed25519, and RFC 3161 TSA hook."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, ConfigDict, Field

from trace_evidence.worm import WORMStore

IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")


class EvidenceArtifactEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact_type: str
    filename: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(ge=0)
    storage_key: str


class CaptureManifest(BaseModel):
    """Signed forensic manifest for a collection capture (COL-5, EVD-3, EVD-4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    capture_id: UUID
    job_id: UUID
    target_url: str
    final_url: str
    captured_at_utc: str
    captured_at_ist: str
    ntp_synced: bool = True
    artefacts: tuple[EvidenceArtifactEntry, ...]
    rfc3161_tsa_token_b64: str | None = None
    manifest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    public_key_hex: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature_hex: str = Field(pattern=r"^[a-f0-9]{128}$")


class ManifestVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    capture_id: UUID
    checked_artefacts: int
    broken_artefacts: tuple[str, ...] = ()
    signature_valid: bool
    reason: str | None = None


def request_rfc3161_timestamp(digest_hex: str, *, tsa_url: str | None = None) -> str | None:
    """Optional RFC 3161 TSA timestamping hook (EVD-4)."""
    url = tsa_url or os.environ.get("TRACE_TSA_URL", "").strip()
    if not url:
        return None
    try:
        # Lightweight RFC 3161 DER/HTTP hook; production setups can route via pyHanko/OpenSSL TSA
        payload = hashlib.sha256(bytes.fromhex(digest_hex)).digest()
        resp = httpx.post(
            url,
            content=payload,
            headers={"Content-Type": "application/timestamp-query"},
            timeout=3.0,
        )
        if resp.status_code == 200 and resp.content:
            return base64.b64encode(resp.content).decode("ascii")
    except httpx.HTTPError:
        return None
    return None


def _canonical_manifest_body(
    *,
    capture_id: UUID,
    job_id: UUID,
    target_url: str,
    final_url: str,
    captured_at_utc: str,
    captured_at_ist: str,
    ntp_synced: bool,
    artefacts: tuple[EvidenceArtifactEntry, ...],
) -> bytes:
    body = {
        "capture_id": str(capture_id),
        "job_id": str(job_id),
        "target_url": target_url,
        "final_url": final_url,
        "captured_at_utc": captured_at_utc,
        "captured_at_ist": captured_at_ist,
        "ntp_synced": ntp_synced,
        "artefacts": [a.model_dump() for a in artefacts],
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def build_and_sign_manifest(
    *,
    capture_id: UUID,
    job_id: UUID,
    target_url: str,
    final_url: str,
    artefacts: list[EvidenceArtifactEntry],
    private_key: Ed25519PrivateKey,
    captured_at: datetime | None = None,
    ntp_synced: bool = True,
    tsa_url: str | None = None,
) -> CaptureManifest:
    """Create UTC+IST timestamped manifest and sign with Ed25519 (COL-5)."""
    ts_utc = (captured_at or datetime.now(UTC)).astimezone(UTC)
    ts_ist = ts_utc.astimezone(IST_TZ)
    utc_str = ts_utc.isoformat(timespec="seconds")
    ist_str = ts_ist.isoformat(timespec="seconds")
    art_tuple = tuple(artefacts)

    canonical = _canonical_manifest_body(
        capture_id=capture_id,
        job_id=job_id,
        target_url=target_url,
        final_url=final_url,
        captured_at_utc=utc_str,
        captured_at_ist=ist_str,
        ntp_synced=ntp_synced,
        artefacts=art_tuple,
    )
    manifest_sha256 = hashlib.sha256(canonical).hexdigest()
    signature_hex = private_key.sign(canonical).hex()
    public_key_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    tsa_b64 = request_rfc3161_timestamp(manifest_sha256, tsa_url=tsa_url)

    return CaptureManifest(
        capture_id=capture_id,
        job_id=job_id,
        target_url=target_url,
        final_url=final_url,
        captured_at_utc=utc_str,
        captured_at_ist=ist_str,
        ntp_synced=ntp_synced,
        artefacts=art_tuple,
        rfc3161_tsa_token_b64=tsa_b64,
        manifest_sha256=manifest_sha256,
        public_key_hex=public_key_hex,
        signature_hex=signature_hex,
    )


def verify_manifest_and_artefacts(
    manifest: CaptureManifest,
    store: WORMStore,
    *,
    trusted_public_keys_hex: set[str] | None = None,
) -> ManifestVerificationResult:
    """Recompute SHA-256 of every stored artefact and verify Ed25519 manifest signature (EVD-3)."""
    if trusted_public_keys_hex is not None and (
        manifest.public_key_hex.lower() not in {k.lower() for k in trusted_public_keys_hex}
    ):
        return ManifestVerificationResult(
            valid=False,
            capture_id=manifest.capture_id,
            checked_artefacts=0,
            signature_valid=False,
            reason="Manifest signer public key not pinned in trusted set",
        )
    canonical = _canonical_manifest_body(
        capture_id=manifest.capture_id,
        job_id=manifest.job_id,
        target_url=manifest.target_url,
        final_url=manifest.final_url,
        captured_at_utc=manifest.captured_at_utc,
        captured_at_ist=manifest.captured_at_ist,
        ntp_synced=manifest.ntp_synced,
        artefacts=manifest.artefacts,
    )
    actual_manifest_sha = hashlib.sha256(canonical).hexdigest()
    if actual_manifest_sha != manifest.manifest_sha256:
        return ManifestVerificationResult(
            valid=False,
            capture_id=manifest.capture_id,
            checked_artefacts=0,
            signature_valid=False,
            reason="Manifest SHA-256 mismatch",
        )

    pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(manifest.public_key_hex))
    try:
        pub_key.verify(bytes.fromhex(manifest.signature_hex), canonical)
    except InvalidSignature:
        return ManifestVerificationResult(
            valid=False,
            capture_id=manifest.capture_id,
            checked_artefacts=0,
            signature_valid=False,
            reason="Ed25519 manifest signature invalid",
        )

    broken: list[str] = []
    for art in manifest.artefacts:
        try:
            store.read_verified(art.storage_key, art.sha256)
        except Exception:
            broken.append(f"{art.artifact_type}:{art.filename}")

    if broken:
        return ManifestVerificationResult(
            valid=False,
            capture_id=manifest.capture_id,
            checked_artefacts=len(manifest.artefacts),
            broken_artefacts=tuple(broken),
            signature_valid=True,
            reason=f"Artefact hash verification failed: {', '.join(broken)}",
        )

    return ManifestVerificationResult(
        valid=True,
        capture_id=manifest.capture_id,
        checked_artefacts=len(manifest.artefacts),
        broken_artefacts=(),
        signature_valid=True,
    )
