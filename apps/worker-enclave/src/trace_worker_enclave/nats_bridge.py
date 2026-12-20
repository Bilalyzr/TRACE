"""Signed NATS JetStream bridge helpers for Collection Enclave (worker-enclave)."""

from __future__ import annotations

from typing import Any

import nats
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_evidence.signing import sign_nats_envelope, verify_nats_envelope

from trace_domain import CollectRequest, CollectResult, EnrichRequest, EnrichResult


def decode_collect_request(
    raw_bytes: bytes, *, trusted_keys: set[str] | None = None
) -> CollectRequest:
    return verify_nats_envelope(
        raw_bytes,
        expected_subject="collect.request",
        schema_cls=CollectRequest,
        trusted_public_keys_hex=trusted_keys,
    )


def decode_enrich_request(
    raw_bytes: bytes, *, trusted_keys: set[str] | None = None
) -> EnrichRequest:
    return verify_nats_envelope(
        raw_bytes,
        expected_subject="enrich.request",
        schema_cls=EnrichRequest,
        trusted_public_keys_hex=trusted_keys,
    )


async def publish_collect_result(
    nats_url: str,
    result: CollectResult,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    env = sign_nats_envelope(subject="collect.result", model=result, private_key=private_key)
    nc = await nats.connect(nats_url)
    try:
        js = nc.jetstream()
        ack = await js.publish("collect.result", env.model_dump_json().encode("utf-8"))
        return {"stream": ack.stream, "seq": ack.seq}
    finally:
        await nc.close()


async def publish_enrich_result(
    nats_url: str,
    result: EnrichResult,
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    env = sign_nats_envelope(subject="enrich.result", model=result, private_key=private_key)
    nc = await nats.connect(nats_url)
    try:
        js = nc.jetstream()
        ack = await js.publish("enrich.result", env.model_dump_json().encode("utf-8"))
        return {"stream": ack.stream, "seq": ack.seq}
    finally:
        await nc.close()
