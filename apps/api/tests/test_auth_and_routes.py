"""Unit tests for OIDC JWT decoding, recent-auth enforcement, OPA wiring, and audit hashing."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession
from trace_api.audit.service import GENESIS_HASH, AuditService, compute_audit_hash
from trace_api.auth.jwt import decode_oidc_token, is_recent_auth
from trace_api.auth.opa import OPAClient, get_opa_client
from trace_api.db.session import get_db_session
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


def test_cf01_config_admin_publish_201_and_unauthorized_403(monkeypatch: Any) -> None:
    """CF-01: authorized config_admin publishes ruleset (201); unauthorized analyst gets 403."""
    from contextlib import asynccontextmanager

    from trace_api.auth.jwt import get_current_user
    from trace_api.routes import scoring as scoring_routes

    class _RoleOPA(OPAClient):
        async def check_allow(self, *, action: str, user: UserPrincipal, **kwargs: Any) -> bool:
            if action == "api:access":
                return True
            if action == "config:write":
                return UserRole.CONFIG_ADMIN in user.roles
            return False

    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.scalar = AsyncMock(return_value=None)
    mock_session.add = MagicMock()

    @asynccontextmanager
    async def _fake_audit_sm():  # type: ignore[no-untyped-def]
        yield AsyncMock(spec=AsyncSession)

    async def _noop_audit(*args: Any, **kwargs: Any) -> None:
        return None

    monkeypatch.setattr(scoring_routes, "get_audit_sessionmaker", lambda: _fake_audit_sm)
    monkeypatch.setattr(AuditService, "append_event", _noop_audit)

    rules_yaml = """
ruleset: cf01-ruleset
version: "2027.01.01-cf01"
rules:
  - id: P01
    group: payment
    title: UPI Mode
    applicable: "payment.info_found == true"
    condition: "'upi' in payment.modes"
    weight: 5
    explain: "UPI"
"""
    app.dependency_overrides[get_opa_client] = lambda: _RoleOPA("http://127.0.0.1:9")
    app.dependency_overrides[get_db_session] = lambda: mock_session

    try:
        client = TestClient(app)

        app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
            user_id="usr-anl-cf01",
            username="analyst",
            roles=(UserRole.ANALYST,),
            unit="cyber-chennai",
            district="chennai",
            auth_time=int(time.time()),
        )
        r_denied = client.post("/v1/config/rulesets/publish", json={"yaml_content": rules_yaml})
        assert r_denied.status_code == 403

        app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
            user_id="usr-cfg-cf01",
            username="cfgadmin",
            roles=(UserRole.CONFIG_ADMIN,),
            unit="hq",
            district="statewide",
            auth_time=int(time.time()),
        )
        r_ok = client.post("/v1/config/rulesets/publish", json={"yaml_content": rules_yaml})
        assert r_ok.status_code == 201
        assert r_ok.json()["ruleset"] == "cf01-ruleset"
    finally:
        app.dependency_overrides.clear()


def test_auditor_and_unconfirmed_notice_controls_blocked() -> None:
    """Verify auditor cannot invoke lookup/recollect and unconfirmed notices cannot approve."""
    from uuid import uuid4

    from trace_api.auth.jwt import get_current_user
    from trace_api.db.models import Assessment

    class _PolicyOPA(OPAClient):
        async def check_allow(self, *, action: str, user: UserPrincipal, **kwargs: Any) -> bool:
            if action == "api:access":
                return True
            if action == "indicator:collect":
                return any(r in (UserRole.ANALYST, UserRole.SUPERVISOR) for r in user.roles)
            if action == "notice:approve":
                return any(r in (UserRole.SUPERVISOR, UserRole.LEGAL_REVIEWER) for r in user.roles)
            return False

    fake_session = AsyncMock(spec=AsyncSession)
    aid = uuid4()
    unconfirmed = Assessment(
        id=aid,
        indicator_id=uuid4(),
        fraud_category="job_recruitment_scam",
        risk_score=80.0,
        verification_status="pending",
        verified_by=None,
        whitelisted_conflict=False,
        unit="hq",
        district="statewide",
    )
    res_mock = MagicMock()
    res_mock.scalar_one_or_none.return_value = unconfirmed
    fake_session.execute = AsyncMock(return_value=res_mock)

    app.dependency_overrides[get_opa_client] = lambda: _PolicyOPA("http://127.0.0.1:9")
    app.dependency_overrides[get_db_session] = lambda: fake_session
    try:
        client = TestClient(app)
        app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
            user_id="usr-aud-blk",
            username="auditor",
            roles=(UserRole.AUDITOR,),
            unit="hq",
            district="statewide",
            auth_time=int(time.time()),
        )
        r_lu = client.post(
            "/v1/indicators/lookup",
            json={"value": "https://scam.example.invalid/pay", "indicator_type": "url"},
        )
        assert r_lu.status_code == 403

        r_rc = client.post(f"/v1/indicators/{uuid4()}/recollect")
        assert r_rc.status_code == 403

        app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
            user_id="usr-sup-blk",
            username="supervisor",
            roles=(UserRole.SUPERVISOR,),
            unit="hq",
            district="statewide",
            auth_time=int(time.time()),
        )
        r_unconf = client.post(f"/v1/notices/{aid}/approve")
        assert r_unconf.status_code == 409
    finally:
        app.dependency_overrides.clear()
