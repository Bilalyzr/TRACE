"""Ed25519 signing and verification for NATS inter-zone envelopes and capture manifests."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, ConfigDict, Field


class EnvelopeSignatureError(ValueError):
    """Raised when an inter-zone NATS envelope fails Ed25519 signature verification."""


class SignedNatsEnvelope(BaseModel):
    """Ed25519-signed envelope carried over NATS JetStream."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any]
    signed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    public_key_hex: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature_hex: str = Field(pattern=r"^[a-f0-9]{128}$")


def canonical_envelope_bytes(subject: str, payload: dict[str, Any], signed_at: datetime) -> bytes:
    body = {
        "subject": subject,
        "payload": payload,
        "signed_at": signed_at.astimezone(UTC).isoformat(timespec="microseconds"),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_nats_envelope(
    *,
    subject: str,
    model: BaseModel,
    private_key: Ed25519PrivateKey,
) -> SignedNatsEnvelope:
    """Serialize a strict Pydantic contract and sign it with Ed25519."""
    payload = model.model_dump(mode="json")
    signed_at = datetime.now(UTC)
    canonical = canonical_envelope_bytes(subject, payload, signed_at)
    sig_hex = private_key.sign(canonical).hex()
    pub_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return SignedNatsEnvelope(
        subject=subject,
        payload=payload,
        signed_at=signed_at,
        public_key_hex=pub_hex,
        signature_hex=sig_hex,
    )


def verify_nats_envelope[ModelT: BaseModel](
    raw_bytes: bytes | str,
    *,
    expected_subject: str,
    schema_cls: type[ModelT],
    trusted_public_keys_hex: set[str] | None = None,
) -> ModelT:
    """Verify Ed25519 signature, subject match, and strict Pydantic schema (COL-12)."""
    envelope = SignedNatsEnvelope.model_validate_json(raw_bytes)
    if envelope.subject != expected_subject:
        raise EnvelopeSignatureError(
            f"Subject mismatch: expected {expected_subject}, got {envelope.subject}"
        )
    if (
        trusted_public_keys_hex is not None
        and envelope.public_key_hex not in trusted_public_keys_hex
    ):
        raise EnvelopeSignatureError(f"Untrusted signer public key: {envelope.public_key_hex}")

    if (
        envelope.signed_at.tzinfo is None
        or not -30 <= (datetime.now(UTC) - envelope.signed_at).total_seconds() <= 300
    ):
        raise EnvelopeSignatureError("Envelope outside replay window")
    pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope.public_key_hex))
    canonical = canonical_envelope_bytes(envelope.subject, envelope.payload, envelope.signed_at)
    try:
        pub_key.verify(bytes.fromhex(envelope.signature_hex), canonical)
    except InvalidSignature as exc:
        raise EnvelopeSignatureError("Invalid Ed25519 signature on NATS envelope") from exc

    return schema_cls.model_validate(envelope.payload)
