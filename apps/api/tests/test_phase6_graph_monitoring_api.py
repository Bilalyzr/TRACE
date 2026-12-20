"""Integration tests for Phase 6 Graph JSON (INF-6), Ad-Hoc Lookup (W3), and Alerts APIs."""

from __future__ import annotations

import os
import time
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import Alert, AuditEvent, Cluster, Edge, Indicator, get_app_sessionmaker
from trace_api.main import app

pytestmark = pytest.mark.skipif(
    os.environ.get("TRACE_RUN_INTEGRATION_TESTS") != "1",
    reason="Requires live Core Zone Postgres + OPA (TRACE_RUN_INTEGRATION_TESTS=1)",
)


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


def _token(priv: Any, *, user_id: str, role: str, unit: str = "cyber-chennai") -> str:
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
        headers={"kid": "test-kid-p6"},
    )


@pytest.mark.asyncio
async def test_phase6_graph_lookup_and_alerts_endpoints() -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    analyst_tok = _token(rsa_priv, user_id="usr-anl-p6", role="analyst")
    mdu_tok = _token(rsa_priv, user_id="usr-mdu-p6", role="analyst", unit="cyber-madurai")
    cfg_tok = _token(rsa_priv, user_id="usr-cfg-p6", role="config_admin")

    cid = uuid4()
    ind_a = uuid4()
    ind_b = uuid4()
    ind_c = uuid4()
    alert_id = uuid4()

    app_sm = get_app_sessionmaker()
    async with app_sm() as sess:
        cl = Cluster(
            id=cid,
            label="Cluster: Apex Labs",
            primary_category="investment_trading_scam",
            size=3,
            summary="3 linked sites via MERCH_TRACE_LAB_88421",
            confidence=0.92,
            unit="cyber-chennai",
            district="chennai",
        )
        sess.add(cl)
        await sess.flush()

        for iid, slug in (
            (ind_a, "14-cluster-a"),
            (ind_b, "14-cluster-b"),
            (ind_c, "14-cluster-c"),
        ):
            sess.add(
                Indicator(
                    id=iid,
                    indicator_type="url",
                    canonical_value=f"http://scam-range:8099/sites/{slug}?t={cid}",
                    unit="cyber-chennai",
                    district="chennai",
                    cluster_id=cid,
                )
            )
        await sess.flush()

        sess.add_all(
            [
                Edge(
                    id=uuid4(),
                    src_indicator_id=ind_a,
                    dst_indicator_id=ind_b,
                    cluster_id=cid,
                    edge_type="shared_gateway_merchant_id",
                    strength="exact",
                    weight=1.0,
                    evidence_ref={"merchant_id": "MERCH_TRACE_LAB_88421"},
                ),
                Edge(
                    id=uuid4(),
                    src_indicator_id=ind_b,
                    dst_indicator_id=ind_c,
                    cluster_id=cid,
                    edge_type="shared_vpa",
                    strength="exact",
                    weight=1.0,
                    evidence_ref={"vpa": "apexcollect99@ybl"},
                ),
                Alert(
                    id=alert_id,
                    indicator_id=ind_a,
                    severity="high",
                    title="Payment ID changed on cluster-a",
                    details={"rule_code": "MON_PAYMENT_ID_CHANGED"},
                ),
            ]
        )
        await sess.commit()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. config_admin denied indicator graph read (OPA RBAC)
            r_x = await client.get(
                f"/v1/indicators/{ind_a}/graph?depth=2",
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_x.status_code == 403

            # 2. Cross-unit analyst denied alert ack (OPA ABAC unit/district check)
            r_ack_x = await client.post(
                f"/v1/alerts/{alert_id}/ack",
                headers={"Authorization": f"Bearer {mdu_tok}"},
            )
            assert r_ack_x.status_code == 403

            # 3. Analyst gets 2-hop Cytoscape graph + cluster summary
            r_g = await client.get(
                f"/v1/indicators/{ind_a}/graph?depth=2",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_g.status_code == 200
            g = r_g.json()
            assert g["stats"]["node_count"] == 3
            assert g["cluster"]["size"] == 3
            assert len(g["elements"]["edges"]) == 2

            # 3. Ad-hoc manual lookup (W3)
            r_lu = await client.post(
                "/v1/indicators/lookup",
                json={"value": f"https://manual-{cid}.invalid/pay", "indicator_type": "url"},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_lu.status_code == 202
            assert r_lu.json()["provenance"] == "manual"

            # 4. List, acknowledge, and export alerts (CSV & XLSX)
            r_al = await client.get(
                "/v1/alerts?unacked_only=true",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_al.status_code == 200
            assert any(a["id"] == str(alert_id) for a in r_al.json())

            r_ack = await client.post(
                f"/v1/alerts/{alert_id}/ack",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_ack.status_code == 200
            assert r_ack.json()["acknowledged_by"] == "usr-anl-p6"

            r_csv = await client.get(
                "/v1/alerts/export?format=csv",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_csv.status_code == 200
            assert "Payment ID changed on cluster-a" in r_csv.text

            r_xlsx = await client.get(
                "/v1/alerts/export?format=xlsx",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_xlsx.status_code == 200
            assert r_xlsx.content[:2] == b"PK"

        async with app_sm() as sess:
            ack_aud = (
                await sess.execute(
                    select(AuditEvent.action).where(AuditEvent.object_ref == f"alert:{alert_id}")
                )
            ).scalar_one_or_none()
            assert ack_aud == "alert:ack"
    finally:
        app.dependency_overrides.clear()
