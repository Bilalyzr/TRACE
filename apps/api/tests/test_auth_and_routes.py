"""Unit tests for OIDC JWT decoding, recent-auth enforcement, OPA wiring, and audit hashing."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from trace_api.audit.service import GENESIS_HASH, compute_audit_hash
from trace_api.auth.jwt import decode_oidc_token, is_recent_auth
from trace_api.auth.opa import OPAClient, get_opa_client
from trace_api.main import app

from trace_domain import UserPrincipal, UserRole


def _make_rs256_token(private_key: Any, claims: dict[str, Any]) -> str:
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})


def test_decode_oidc_token_and_recent_auth() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    now = int(time.time())

    token = _make_rs256_token(
        private_key,
        {
            "sub": "usr-sup-1",
            "preferred_username": "sup.chennai",
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "exp": now + 300,
            "iat": now,
            "auth_time": now - 60,
            "realm_access": {"roles": ["supervisor"]},
            "unit": "cyber-chennai",
            "district": "chennai",
            "amr": ["pwd", "otp"],
        },
    )
    principal = decode_oidc_token(
        token,
        public_key,
        issuer="http://keycloak:8080/realms/trace",
        audience="trace-api",
        verify_audience=True,
    )
    assert principal.user_id == "usr-sup-1"
    assert principal.roles == (UserRole.SUPERVISOR,)
    assert principal.unit == "cyber-chennai"
    assert principal.district == "chennai"
    assert is_recent_auth(principal, max_age_seconds=900)

    stale = UserPrincipal(
        user_id="usr-sup-1",
        username="sup.chennai",
        roles=(UserRole.SUPERVISOR,),
        unit="cyber-chennai",
        district="chennai",
        auth_time=now - 3600,
    )
    assert not is_recent_auth(stale, max_age_seconds=900)


def test_compute_audit_hash_is_deterministic_and_tamper_sensitive() -> None:
    ts = datetime(2026, 12, 20, 10, 0, 0, 123456, tzinfo=UTC)
    h1 = compute_audit_hash(
        prev_hash=GENESIS_HASH,
        ts=ts,
        actor="usr-1",
        action="indicator:verify",
        object_ref="indicator:abc",
        details={"model_version": "qwen3-8b", "ruleset_version": "v1.0.0"},
    )
    h2 = compute_audit_hash(
        prev_hash=GENESIS_HASH,
        ts=ts,
        actor="usr-1",
        action="indicator:verify",
        object_ref="indicator:abc",
        details={"ruleset_version": "v1.0.0", "model_version": "qwen3-8b"},
    )
    h_tampered = compute_audit_hash(
        prev_hash=GENESIS_HASH,
        ts=ts,
        actor="usr-2",
        action="indicator:verify",
        object_ref="indicator:abc",
        details={"model_version": "qwen3-8b", "ruleset_version": "v1.0.0"},
    )
    assert h1 == h2
    assert h1 != h_tampered


def test_metrics_endpoint_and_fail_closed_opa() -> None:
    class DenyOPA(OPAClient):
        async def check_allow(self, **kwargs: Any) -> bool:
            return False

    from trace_api.auth.jwt import get_current_user

    app.dependency_overrides[get_opa_client] = lambda: DenyOPA("http://127.0.0.1:9")
    app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
        user_id="usr-cfg-1",
        username="cfg",
        roles=(UserRole.CONFIG_ADMIN,),
        unit="hq",
        district="statewide",
        auth_time=int(time.time()),
    )
    try:
        client = TestClient(app)
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "trace_api_health_checks_total" in metrics.text

        denied = client.get("/v1/audit")
        assert denied.status_code == 403
    finally:
        app.dependency_overrides.clear()
