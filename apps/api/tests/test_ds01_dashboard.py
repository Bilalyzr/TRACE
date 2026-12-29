"""Dashboard KPI endpoint acceptance test (DS-01)."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import Action, Assessment, Indicator, get_app_sessionmaker
from trace_api.main import app

pytestmark = pytest.mark.usefixtures("isolated_database")


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


def _token(priv: Any, *, user_id: str, role: str, unit: str = "cyber-ds01") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": user_id,
            "preferred_username": user_id,
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "exp": now + 600,
            "iat": now,
            "auth_time": now - 10,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": "chennai",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-ds01"},
    )


@pytest.mark.asyncio
async def test_ds01_dashboard_kpi_counts() -> None:
    """DS-01: GET /v1/metrics/kpi returns 200 with seeded inventory/assessment/notice KPIs."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    sup_tok = _token(key, user_id="usr-sup-ds01", role="supervisor", unit="cyber-ds01")

    tag = uuid4().hex[:8]
    ind_crit = uuid4()
    ind_high = uuid4()
    ind_low = uuid4()
    ass_crit = uuid4()
    ass_high = uuid4()
    ass_low = uuid4()
    act_id = uuid4()

    sessions = get_app_sessionmaker()
    try:
        async with sessions.begin() as sess:
            now = datetime.now(UTC)
            sess.add_all(
                [
                    Indicator(
                        id=ind_crit,
                        indicator_type="url",
                        canonical_value=f"https://ds01-crit-{tag}.example.in/",
                        unit="cyber-ds01",
                        district="chennai",
                        first_seen_at=now,
                        last_seen_at=now,
                    ),
                    Indicator(
                        id=ind_high,
                        indicator_type="url",
                        canonical_value=f"https://ds01-high-{tag}.example.in/",
                        unit="cyber-ds01",
                        district="chennai",
                        first_seen_at=now,
                        last_seen_at=now,
                    ),
                    Indicator(
                        id=ind_low,
                        indicator_type="url",
                        canonical_value=f"https://ds01-low-{tag}.example.in/",
                        unit="cyber-ds01",
                        district="chennai",
                        first_seen_at=now,
                        last_seen_at=now,
                    ),
                ]
            )
            await sess.flush()
            sess.add_all(
                [
                    Assessment(
                        id=ass_crit,
                        indicator_id=ind_crit,
                        fraud_category="investment_trading_scam",
                        risk_score=85.0,
                        verification_status="confirmed",
                        verified_by="usr-sup-ds01",
                        unit="cyber-ds01",
                        district="chennai",
                        rationale={"final_level": "critical"},
                    ),
                    Assessment(
                        id=ass_high,
                        indicator_id=ind_high,
                        fraud_category="job_recruitment_scam",
                        risk_score=60.0,
                        verification_status="pending",
                        unit="cyber-ds01",
                        district="chennai",
                        rationale={"final_level": "high"},
                    ),
                    Assessment(
                        id=ass_low,
                        indicator_id=ind_low,
                        fraud_category="other_cyber_fraud",
                        risk_score=10.0,
                        verification_status="pending",
                        unit="cyber-ds01",
                        district="chennai",
                        rationale={"final_level": "low"},
                    ),
                ]
            )
            await sess.flush()
            sess.add(
                Action(
                    id=act_id,
                    assessment_id=ass_crit,
                    action_type="section_79_3_b_notice",
                    status="final",
                    approved_by="usr-sup-ds01",
                    unit="cyber-ds01",
                    district="chennai",
                )
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            resp = await client.get(
                "/v1/metrics/kpi",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert resp.status_code == 200
            kpi = resp.json()
            assert kpi["total_indicators"] >= 3
            assert kpi["pending_assessments"] >= 2
            assert kpi["confirmed_assessments"] >= 1
            assert kpi["total_actions"] >= 1
            assert kpi["final_notices_issued"] >= 1

            # Empty out-of-scope district shows zero records and None for unavailable metrics
            empty_tok = _token(key, user_id="usr-sup-empty", role="supervisor", unit="cyber-empty")
            r_empty = await client.get(
                "/v1/metrics/kpi",
                headers={"Authorization": f"Bearer {empty_tok}"},
            )
            assert r_empty.status_code == 200
            ek = r_empty.json()
            assert ek["total_indicators"] == 0
            assert ek["pending_assessments"] == 0
            assert ek["confirmed_assessments"] == 0
            assert ek["g1_estimated_minutes_saved"] is None
            assert ek["g3_sla_ratio"] is None

            # Verify risk-level counts via /v1/indicators scoping filter
            for lvl in ("critical", "high", "low"):
                r_lvl = await client.get(
                    f"/v1/indicators?risk_level={lvl}",
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
                assert r_lvl.status_code == 200
                assert len(r_lvl.json()) >= 1
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            for iid in (ind_crit, ind_high, ind_low):
                row = await cleanup.get(Indicator, iid)
                if row is not None:
                    await cleanup.delete(row)
