"""Phase 16 live DB/OPA integration tests for MO-01/02, CF-01, and Phase 14 SQL checks."""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import jwt
import openpyxl
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import (
    Alert,
    Assessment,
    ConfigVersion,
    Indicator,
    MonitorJob,
    get_app_sessionmaker,
)
from trace_api.db.models import Complaint, IngestBatch, Mention
from trace_api.main import app
from trace_worker_core.dispatch import schedule_due

from trace_scoring import RiskScoringEngine, parse_ruleset_yaml

pytestmark = pytest.mark.usefixtures("isolated_database")


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


def _token(
    priv: Any,
    *,
    user_id: str,
    role: str,
    unit: str = "cyber-p16",
    district: str = "chennai",
    auth_age_s: int = 5,
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": user_id,
            "preferred_username": user_id,
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "exp": now + 600,
            "iat": now,
            "auth_time": now - auth_age_s,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": district,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-p16"},
    )


@pytest.mark.asyncio
async def test_mo01_mo02_schedule_restart_exports_and_phase14_sql() -> None:
    """MO-01/02: single-run due scheduling survives restart, UTC Z exports match, P14 SQL valid."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    sup_tok = _token(key, user_id="usr-sup-p16", role="supervisor", unit="cyber-p16")

    tag = uuid4().hex[:8]
    ind_id = uuid4()
    mon_id = uuid4()
    alert_id = uuid4()
    batch_id = uuid4()
    sessions = get_app_sessionmaker()
    alert_ts = datetime(2027, 1, 1, 16, 0, 0, tzinfo=UTC)
    try:
        async with sessions.begin() as sess:
            sess.add(
                IngestBatch(
                    id=batch_id,
                    source_name="p16.csv",
                    unit="cyber-p16",
                    district="chennai",
                    file_sha256="c" * 64,
                    storage_uri="worm://evidence/cc/p16.csv",
                    mapping_profile="ncrp_standard",
                    schema_confirmed=True,
                    record_count=1,
                    accepted_count=1,
                    rejected_count=0,
                    duplicate_count=0,
                    status="completed",
                    created_by="usr-sup-p16",
                )
            )
            sess.add(
                Indicator(
                    id=ind_id,
                    indicator_type="url",
                    canonical_value=f"https://p16-mon-{tag}.example.in/",
                    unit="cyber-p16",
                    district="chennai",
                )
            )
            await sess.flush()
            comp = Complaint(
                id=uuid4(),
                batch_id=batch_id,
                external_ref=f"SYN-P16-{tag}",
                ncrp_id=f"SYN-P16-{tag}",
                narrative_redacted="Synthetic job scam narrative for Phase 14 SQL check",
                unit="cyber-p16",
                district="chennai",
            )
            sess.add(comp)
            await sess.flush()
            sess.add(Mention(complaint_id=comp.id, indicator_id=ind_id, mention_role="suspect"))
            sess.add(
                MonitorJob(
                    id=mon_id,
                    indicator_id=ind_id,
                    tier="critical",
                    cadence_cron="0 */6 * * *",
                    enabled=True,
                    next_run_at=datetime.now(UTC) - timedelta(minutes=5),
                )
            )
            await sess.flush()
            sess.add(
                Alert(
                    id=alert_id,
                    monitor_job_id=mon_id,
                    indicator_id=ind_id,
                    severity="high",
                    title=f"Payment identifiers rotated on p16-mon-{tag}.example.in",
                    details={
                        "changed_dimensions": ["payment_identifiers"],
                        "old_value": ["pay.scam@ybl"],
                        "new_value": ["new@okaxis"],
                        "source": "payment_intel",
                        "timestamp": "2027-01-01T16:00:00Z",
                        "previous_capture": str(uuid4()),
                        "capture": str(uuid4()),
                    },
                    created_at=alert_ts,
                )
            )

        # Controlled-clock scheduling: executes due job exactly once, survives restart replay.
        await schedule_due(sessions)
        await schedule_due(sessions)  # Simulated restart immediately after cycle
        async with sessions() as verify_s:
            enqueued = int(
                await verify_s.scalar(
                    text("SELECT count(*) FROM workflow_operation WHERE monitor_id = :mid"),
                    {"mid": mon_id},
                )
                or 0
            )
            assert enqueued == 1
            mon_after = await verify_s.get(MonitorJob, mon_id)
            assert mon_after is not None
            assert mon_after.next_run_at is not None
            assert mon_after.next_run_at > datetime.now(UTC) + timedelta(hours=5)

            # Verify Phase 14 SQL queries execute cleanly on live PostgreSQL
            nar = (
                await verify_s.execute(
                    text(
                        """SELECT DISTINCT c.id, c.narrative_redacted
                        FROM mention m
                        JOIN complaint c ON c.id = m.complaint_id
                        WHERE m.indicator_id = :iid
                          AND m.is_victim_pii = false
                          AND m.mention_role <> 'victim'
                          AND c.unit = :unit
                          AND c.district = :district
                        ORDER BY c.id
                        LIMIT 5"""
                    ),
                    {"iid": ind_id, "unit": "cyber-p16", "district": "chennai"},
                )
            ).all()
            assert len(nar) == 1
            prior_cnt = await verify_s.scalar(
                text(
                    """SELECT COUNT(DISTINCT m.complaint_id)
                    FROM mention m
                    WHERE m.indicator_id = :iid
                      AND m.is_victim_pii = false
                      AND m.mention_role <> 'victim'"""
                ),
                {"iid": ind_id},
            )
            assert int(prior_cnt or 0) == 1
            neighbors = (
                await verify_s.execute(
                    text(
                        """SELECT e.edge_type, e.strength, i2.id, i2.registry_status,
                                  i2.blacklist_status
                        FROM edge e
                        JOIN indicator i2
                          ON i2.id = CASE
                            WHEN e.src_indicator_id = :iid THEN e.dst_indicator_id
                            ELSE e.src_indicator_id
                          END
                        WHERE (e.src_indicator_id = :iid OR e.dst_indicator_id = :iid)
                          AND i2.unit = :unit
                          AND i2.district = :district"""
                    ),
                    {"iid": ind_id, "unit": "cyber-p16", "district": "chennai"},
                )
            ).all()
            assert isinstance(neighbors, list)

        # Verify filtered alert API + CSV + XLSX parity & UTC Z timestamps
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_api = await client.get(
                "/v1/alerts?severity=high&unacked_only=true",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_api.status_code == 200
            api_rows = r_api.json()
            assert len(api_rows) == 1
            assert api_rows[0]["created_at"] == "2027-01-01T16:00:00Z"
            assert api_rows[0]["details"]["old_value"] == ["pay.scam@ybl"]
            assert api_rows[0]["details"]["new_value"] == ["new@okaxis"]
            assert api_rows[0]["details"]["source"] == "payment_intel"

            r_csv = await client.get(
                "/v1/alerts/export?format=csv&severity=high&unacked_only=true",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_csv.status_code == 200
            csv_rows = list(csv.DictReader(io.StringIO(r_csv.text)))

            r_xlsx = await client.get(
                "/v1/alerts/export?format=xlsx&severity=high&unacked_only=true",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_xlsx.status_code == 200
            wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
            ws = wb.active
            assert ws is not None
            data = list(ws.iter_rows(values_only=True))
            headers = [str(c) for c in data[0]]
            xlsx_rows = [
                {
                    k: ("" if v is None else str(v))
                    for k, v in dict(zip(headers, r, strict=True)).items()
                }
                for r in data[1:]
            ]
            assert csv_rows == xlsx_rows
            assert csv_rows[0]["created_at"] == "2027-01-01T16:00:00Z"
            parsed_det = json.loads(csv_rows[0]["details"])
            assert parsed_det["source"] == "payment_intel"
            assert parsed_det["old_value"] == ["pay.scam@ybl"]
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            await cleanup.execute(
                text("DELETE FROM workflow_operation WHERE monitor_id = :mid"), {"mid": mon_id}
            )
            row = await cleanup.get(Indicator, ind_id)
            if row is not None:
                await cleanup.delete(row)
            await cleanup.execute(
                text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": batch_id}
            )
            b_row = await cleanup.get(IngestBatch, batch_id)
            if b_row is not None:
                await cleanup.delete(b_row)


@pytest.mark.asyncio
async def test_cf01_five_dynamic_extensions_and_historical_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CF-01: category, web rule, payment flag, mock feed & threshold update without code edits."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    cfg_tok = _token(
        key, user_id="usr-cfg-p16", role="config_admin", unit="hq", district="statewide"
    )
    analyst_tok = _token(key, user_id="usr-anl-p16", role="analyst", unit="cyber-p16")
    sup_tok = _token(key, user_id="usr-sup-p16", role="supervisor", unit="cyber-p16")
    monkeypatch.setenv("TRACE_ENABLE_MOCK_CONNECTORS", "1")

    tag = uuid4().hex[:8]
    ind_id = uuid4()
    ass_old_id = uuid4()
    custom_cat = f"ai_deepfake_impersonation_{tag}"
    custom_ver = f"cf01-v2-{tag}"
    custom_yaml = f"""
ruleset: cf01-ruleset
version: "{custom_ver}"
levels:
  medium: 20
  high: 40
  critical: 75
rules:
  - id: W99
    group: content
    title: Deepfake endorsement claim
    applicable: "content.checked == true"
    condition: "content.deepfake_claim == true"
    weight: 3
    explain: "Synthetic deepfake endorsement detected"
  - id: P99
    group: payment
    title: Rapid mule rotation indicator
    applicable: "payment.info_found == true"
    condition: "payment.mule_rotation == true"
    weight: 2
    explain: "Rapid mule rotation observed"
"""
    sessions = get_app_sessionmaker()
    try:
        async with sessions.begin() as sess:
            sess.add(
                Indicator(
                    id=ind_id,
                    indicator_type="url",
                    canonical_value=f"https://cf01-{tag}.example.in/",
                    unit="cyber-p16",
                    district="chennai",
                )
            )
            await sess.flush()
            sess.add(
                Assessment(
                    id=ass_old_id,
                    indicator_id=ind_id,
                    fraud_category="investment_trading_scam",
                    risk_score=10.0,
                    ruleset_version="historical-v1",
                    verification_status="pending",
                    unit="cyber-p16",
                    district="chennai",
                    rationale={
                        "final_level": "low",
                        "input_snapshot": {
                            "content": {"checked": True, "deepfake_claim": True},
                            "payment": {"info_found": True, "mule_rotation": False},
                        },
                    },
                )
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Unauthorized user denied on config writes (6.12.6)
            assert (
                await client.put(
                    "/v1/config/categories",
                    json={"version_tag": f"unauth-{tag}", "payload": {"categories": []}},
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/v1/config/rulesets/publish",
                    json={"yaml_content": custom_yaml},
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                )
            ).status_code == 403

            # 1. Dynamic fraud category (6.12.1)
            r_cat_dry = await client.post(
                "/v1/config/categories/dry-run",
                json={
                    "payload": {
                        "categories": [{"id": custom_cat, "label": "AI Deepfake Impersonation"}]
                    }
                },
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_cat_dry.status_code == 200
            r_cat = await client.put(
                "/v1/config/categories",
                json={
                    "version_tag": f"cat-{tag}",
                    "payload": {
                        "categories": [{"id": custom_cat, "label": "AI Deepfake Impersonation"}]
                    },
                },
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_cat.status_code == 200, r_cat.text

            # 2, 3, 5. Website rule W99 + payment indicator P99 + threshold high=40
            r_dry = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": custom_yaml, "limit": 50},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_dry.status_code == 200, r_dry.text
            assert r_dry.json()["upgraded_count"] >= 1

            r_pub = await client.post(
                "/v1/config/rulesets/publish",
                json={"yaml_content": custom_yaml},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_pub.status_code == 201, r_pub.text
            assert r_pub.json()["version"] == custom_ver

            # 4. Approved mock TI feed (6.12.4)
            r_conn = await client.put(
                "/v1/config/connectors",
                json={
                    "version_tag": f"conn-{tag}",
                    "payload": {
                        "connectors": [
                            {
                                "name": "mock_blacklist",
                                "label": "Approved Mock Feed",
                                "feed_tier": "mock",
                                "enabled": True,
                                "grade": "B2",
                            }
                        ]
                    },
                },
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_conn.status_code == 200, r_conn.text

            # Verify new category accepted & genuinely unknown category rejected (422)
            r_bad_cat = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_old_id),
                    "decision": "confirmed",
                    "final_category": "nonexistent_category_xyz",
                    "remarks": "Should reject unknown category",
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_bad_cat.status_code == 422

            r_ok_cat = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_old_id),
                    "decision": "confirmed",
                    "final_category": custom_cat,
                    "remarks": "Synthetic evidence reviewed",
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_ok_cat.status_code == 200, r_ok_cat.text

            # Confirm historical assessment preserved original ruleset_version & score (6.12.7)
            async with sessions() as check_s:
                hist_ass = await check_s.get(Assessment, ass_old_id)
                assert hist_ass is not None
                assert hist_ass.ruleset_version == "historical-v1"
                assert hist_ass.risk_score == 10.0

                # New assessment evaluates published YAML dynamically (W99=3/5=60% >= high 40%)
                latest_cv = (
                    (
                        await check_s.execute(
                            select(ConfigVersion)
                            .where(
                                ConfigVersion.config_type.in_(("ruleset", "rulesets")),
                                ConfigVersion.version_tag == custom_ver,
                            )
                            .limit(1)
                        )
                    )
                    .scalars()
                    .first()
                )
                assert latest_cv is not None
                eng = RiskScoringEngine(parse_ruleset_yaml(latest_cv.payload["yaml_content"]))
                new_score = eng.score(
                    {
                        "content": {"checked": True, "deepfake_claim": True},
                        "payment": {"info_found": True, "mule_rotation": False},
                    }
                )
                assert new_score.ruleset_version == custom_ver
                assert new_score.overall.percentage == 60.0
                assert new_score.final_level.value == "high"
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            row = await cleanup.get(Indicator, ind_id)
            if row is not None:
                await cleanup.delete(row)
            cfgs = (
                (
                    await cleanup.execute(
                        select(ConfigVersion).where(
                            ConfigVersion.version_tag.in_([f"cat-{tag}", custom_ver, f"conn-{tag}"])
                        )
                    )
                )
                .scalars()
                .all()
            )
            for c in cfgs:
                await cleanup.delete(c)
