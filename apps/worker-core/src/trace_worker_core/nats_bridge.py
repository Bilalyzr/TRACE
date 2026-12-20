"""Signed NATS JetStream bridge helpers for Core Zone (worker-core)."""

from __future__ import annotations

from typing import Any

import nats
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_evidence.signing import sign_nats_envelope, verify_nats_envelope

from trace_domain import CollectRequest, CollectResult, EnrichRequest, EnrichResult


async def publish_collect_request(
    nats_url: str,
    request: CollectRequest,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    env = sign_nats_envelope(subject="collect.request", model=request, private_key=private_key)
    nc = await nats.connect(nats_url)
    try:
        js = nc.jetstream()
        ack = await js.publish("collect.request", env.model_dump_json().encode("utf-8"))
        return {"stream": ack.stream, "seq": ack.seq}
    finally:
        await nc.close()


async def publish_enrich_request(
    nats_url: str,
    request: EnrichRequest,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    env = sign_nats_envelope(subject="enrich.request", model=request, private_key=private_key)
    nc = await nats.connect(nats_url)
    try:
        js = nc.jetstream()
        ack = await js.publish("enrich.request", env.model_dump_json().encode("utf-8"))
        return {"stream": ack.stream, "seq": ack.seq}
    finally:
        await nc.close()


def decode_collect_result(
    raw_bytes: bytes, *, trusted_keys: set[str] | None = None
) -> CollectResult:
    return verify_nats_envelope(
        raw_bytes,
        expected_subject="collect.result",
        schema_cls=CollectResult,
        trusted_public_keys_hex=trusted_keys,
    )


def decode_enrich_result(raw_bytes: bytes, *, trusted_keys: set[str] | None = None) -> EnrichResult:
    return verify_nats_envelope(
        raw_bytes,
        expected_subject="enrich.result",
        schema_cls=EnrichResult,
        trusted_public_keys_hex=trusted_keys,
    )
