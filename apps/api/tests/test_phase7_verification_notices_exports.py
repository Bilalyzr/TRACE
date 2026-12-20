"""Integration tests for Phase 7 Verification, Sec 79(3)(b) Notices, Exports & Config APIs."""

from __future__ import annotations

import io
import json
import os
import time
from typing import Any
from uuid import uuid4

import httpx
import jwt
import openpyxl
import pytest
import stix2
from cryptography.hazmat.primitives.asymmetric import rsa
from pypdf import PdfReader
from sqlalchemy import select
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import (
    Action,
    Artifact,
    Assessment,
    Capture,
    Cluster,
    ConfigVersion,
    Edge,
    Indicator,
    Observation,
    get_app_sessionmaker,
)
from trace_api.main import app

pytestmark = pytest.mark.skipif(
    os.environ.get("TRACE_RUN_INTEGRATION_TESTS") != "1",
    reason="Requires live Core Zone Postgres + OPA + LibreOffice (TRACE_RUN_INTEGRATION_TESTS=1)",
)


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
    unit: str = "cyber-chennai",
    district: str = "chennai",
    auth_age_s: int = 10,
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
        headers={"kid": "test-kid-p7"},
    )


@pytest.mark.asyncio
async def test_phase7_verification_notices_exports_and_config_gate() -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    analyst_tok = _token(rsa_priv, user_id="usr-anl-p7", role="analyst")
    sup_verifier_tok = _token(rsa_priv, user_id="usr-sup-verifier-p7", role="supervisor")
    legal_approver_tok = _token(rsa_priv, user_id="usr-legal-approver-p7", role="legal_reviewer")
    cfg_tok = _token(
        rsa_priv, user_id="usr-cfg-p7", role="config_admin", unit="hq", district="statewide"
    )

    tag = uuid4().hex[:8]
    cid = uuid4()
    ind_fraud = uuid4()
    ind_linked = uuid4()
    ind_wl = uuid4()
    ind_low = uuid4()
    ind_low_peer = uuid4()

    ass_fraud = uuid4()
    ass_wl = uuid4()
    ass_low = uuid4()

    cap_id = uuid4()

    snapshot_fraud = {
        "payment": {
            "modes": ["upi"],
            "vpas": ["fraudster@okaxis"],
            "gateways": [],
            "crypto_addresses": [],
            "anonymous_transfer": False,
        },
        "domain": {"ips": ["198.51.100.42"], "domain_age_days": 5},
        "content": {"fake_govt_claim": True, "unrealistic_returns": True},
        "flags": {
            "P01": {"applicable": True, "triggered": True},
            "C02": {"applicable": True, "triggered": True},
        },
    }

    app_sm = get_app_sessionmaker()
    async with app_sm() as sess:
        sess.add(
            Cluster(
                id=cid,
                label=f"Cluster-{tag}",
                primary_category="investment_trading_scam",
                size=2,
                unit="cyber-chennai",
                district="chennai",
            )
        )
        await sess.flush()

        sess.add_all(
            [
                Indicator(
                    id=ind_fraud,
                    indicator_type="url",
                    canonical_value=f"https://scam-p7-{tag}.in/invest",
                    registry_status="new",
                    blacklist_status="reported",
                    complaint_count=3,
                    unit="cyber-chennai",
                    district="chennai",
                    cluster_id=cid,
                ),
                Indicator(
                    id=ind_linked,
                    indicator_type="url",
                    canonical_value=f"https://linked-p7-{tag}.in/pay",
                    registry_status="new",
                    unit="cyber-chennai",
                    district="chennai",
                    cluster_id=cid,
                ),
                Indicator(
                    id=ind_wl,
                    indicator_type="url",
                    canonical_value=f"https://legit-bank-p7-{tag}.in/login",
                    registry_status="whitelisted_benign",
                    is_whitelisted=True,
                    unit="cyber-chennai",
                    district="chennai",
                ),
                Indicator(
                    id=ind_low,
                    indicator_type="url",
                    canonical_value=f"https://lowrisk-p7-{tag}.in/",
                    registry_status="new",
                    unit="cyber-chennai",
                    district="chennai",
                ),
                Indicator(
                    id=ind_low_peer,
                    indicator_type="url",
                    canonical_value=f"https://lowrisk-peer-p7-{tag}.in/",
                    registry_status="new",
                    unit="cyber-chennai",
                    district="chennai",
                ),
            ]
        )
        await sess.flush()

        sess.add(
            Edge(
                id=uuid4(),
                src_indicator_id=ind_fraud,
                dst_indicator_id=ind_linked,
                cluster_id=cid,
                edge_type="shared_vpa",
                strength="exact",
                weight=1.0,
                evidence_ref={"vpa": "fraudster@okaxis"},
            )
        )
        sess.add(
            Edge(
                id=uuid4(),
                src_indicator_id=ind_low,
                dst_indicator_id=ind_low_peer,
                edge_type="shared_ip",
                strength="exact",
                weight=0.8,
                evidence_ref={"ip": "198.51.100.99"},
            )
        )
        sess.add(
            Capture(
                id=cap_id,
                indicator_id=ind_fraud,
                job_id=uuid4(),
                target_url=f"https://scam-p7-{tag}.in/invest",
                http_status=200,
                final_url=f"https://scam-p7-{tag}.in/invest",
            )
        )
        await sess.flush()
        sess.add(
            Artifact(
                id=uuid4(),
                capture_id=cap_id,
                artifact_type="screenshot_desktop",
                sha256="a" * 64,
                storage_uri="worm://evidence/aa/test",
                size_bytes=1234,
                quarantine_status="clean",
            )
        )
        sess.add_all(
            [
                Assessment(
                    id=ass_fraud,
                    indicator_id=ind_fraud,
                    cluster_id=cid,
                    fraud_category="investment_trading_scam",
                    risk_score=72.0,
                    verification_status="pending",
                    whitelisted_conflict=False,
                    unit="cyber-chennai",
                    district="chennai",
                    ruleset_version="tn-ccw-default-v1",
                    rationale={
                        "final_level": "high",
                        "recommended_action": "notice_draft",
                        "input_snapshot": snapshot_fraud,
                        "classification": {
                            "primary_category": "investment_trading_scam",
                            "confidence": 0.91,
                        },
                        "payment": {"percentage": 75.0},
                        "overall": {
                            "percentage": 72.0,
                            "flags": [
                                {
                                    "id": "P01",
                                    "group": "payment",
                                    "applicable": True,
                                    "triggered": True,
                                    "weight": 10,
                                },
                                {
                                    "id": "C02",
                                    "group": "content",
                                    "applicable": True,
                                    "triggered": True,
                                    "weight": 10,
                                },
                            ],
                        },
                    },
                ),
                Assessment(
                    id=ass_wl,
                    indicator_id=ind_wl,
                    fraud_category="bank_impersonation",
                    risk_score=60.0,
                    verification_status="confirmed",
                    verified_by="usr-sup-verifier-p7",
                    whitelisted_conflict=True,
                    unit="cyber-chennai",
                    district="chennai",
                    ruleset_version="tn-ccw-default-v1",
                    rationale={"final_level": "high", "input_snapshot": {}},
                ),
                Assessment(
                    id=ass_low,
                    indicator_id=ind_low,
                    fraud_category="other_cyber_fraud",
                    risk_score=10.0,
                    verification_status="pending",
                    whitelisted_conflict=False,
                    unit="cyber-chennai",
                    district="chennai",
                    ruleset_version="tn-ccw-default-v1",
                    rationale={"final_level": "low", "input_snapshot": {}},
                ),
            ]
        )
        await sess.commit()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Queue filter & FRD-C consolidated record + timeline + recollect
            r_list = await client.get(
                "/v1/indicators?sort_by=risk&risk_level=high&verification_status=pending",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_list.status_code == 200
            assert any(item["id"] == str(ind_fraud) for item in r_list.json())

            r_rec = await client.get(
                f"/v1/indicators/{ind_fraud}",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_rec.status_code == 200
            rec_json = r_rec.json()
            assert rec_json["website_type_ai"] == "investment_trading_scam"
            assert rec_json["website_type_verified"] is None
            assert rec_json["evidence_available"] is True

            r_tl = await client.get(
                f"/v1/indicators/{ind_fraud}/timeline",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_tl.status_code == 200
            assert len(r_tl.json()["events"]) >= 1

            r_recol = await client.post(
                f"/v1/indicators/{ind_fraud}/recollect",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_recol.status_code == 202

            # 2. Hard blocker NTC-2: pending blocked (409); whitelisted blocked (403)
            r_pending_blk = await client.post(
                f"/v1/actions/{ind_fraud}/notice",
                json={"language": "en", "addressee_kind": "registrar"},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_pending_blk.status_code == 409

            r_wl_blk = await client.post(
                f"/v1/actions/{ind_wl}/notice",
                json={"language": "en", "addressee_kind": "registrar"},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_wl_blk.status_code == 403

            # 3. Bulk benign rejects >=25 risk, accepts <25 risk (HV-5)
            r_bulk_bad = await client.post(
                "/v1/verifications/bulk-benign",
                json={"assessment_ids": [str(ass_fraud)]},
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_bulk_bad.status_code == 400

            r_bulk_ok = await client.post(
                "/v1/verifications/bulk-benign",
                json={"assessment_ids": [str(ass_low)], "remarks": "Low-risk benign clearance"},
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_bulk_ok.status_code == 200
            assert r_bulk_ok.json()["cleared_count"] == 1

            # 4. Human verification by supervisor verifier (HV-1..3)
            r_ver = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_fraud),
                    "decision": "confirmed",
                    "final_category": "investment_trading_scam",
                    "confirmed_flags": ["P01", "C02"],
                    "remarks": "Confirmed via live capture and UPI check",
                    "supporting_evidence_ids": ["a" * 64],
                },
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_ver.status_code == 200
            assert r_ver.json()["verification_status"] == "confirmed"
            assert r_ver.json()["verified_by"] == "usr-sup-verifier-p7"

            # Verify benign propagation (HV-4): linked ind_low_peer gets review_suggested=True
            r_benign_prop = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_low),
                    "decision": "benign_false_positive",
                    "remarks": "False positive check",
                },
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_benign_prop.status_code == 200
            assert r_benign_prop.json()["review_suggested_propagated"] == 1

            r_peer_rec = await client.get(
                f"/v1/indicators/{ind_low_peer}",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_peer_rec.status_code == 200
            assert r_peer_rec.json()["review_suggested"] is True
            assert r_peer_rec.json()["human_verification_status"] != "benign_false_positive"

            # 5. Notice draft creation (EN + TA + BSA 2023 cert)
            r_draft = await client.post(
                f"/v1/actions/{ind_fraud}/notice",
                json={
                    "language": "both",
                    "addressee_kind": "registrar",
                    "justification_facts": (
                        "Confirmed investment fraud infrastructure collecting funds via UPI."
                    ),
                    "include_bsa_certificate": True,
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_draft.status_code == 201
            action_id = r_draft.json()["action_id"]
            assert r_draft.json()["status"] == "draft"
            assert len(r_draft.json()["documents"]) == 5

            # 6. Four-eyes: verifier usr-sup-verifier-p7 gets 403 on approve
            r_same_user = await client.post(
                f"/v1/actions/{action_id}/approve",
                json={"final_remarks": "Trying self-approval"},
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_same_user.status_code == 403

            # Distinct legal_reviewer with recent auth succeeds and renders EN + TA PDFs
            r_approve = await client.post(
                f"/v1/actions/{action_id}/approve",
                json={"final_remarks": "Approved after legal verification under Sec 79(3)(b)."},
                headers={"Authorization": f"Bearer {legal_approver_tok}"},
            )
            assert r_approve.status_code == 200
            app_json = r_approve.json()
            assert app_json["status"] == "final"
            assert app_json["approved_by"] == "usr-legal-approver-p7"
            final_docs = app_json["documents"]
            assert len(final_docs) == 5

            # Verify DOCX + EN & TA PDFs via LibreOffice + pypdf: Tamil script & no placeholders
            docx_ta_doc = next(d for d in final_docs if d["format"] == "docx_ta")
            r_docx_ta = await client.get(
                f"/v1/documents/{docx_ta_doc['document_id']}",
                headers={"Authorization": f"Bearer {legal_approver_tok}"},
            )
            assert r_docx_ta.status_code == 200

            pdf_ta_doc = next(d for d in final_docs if d["format"] == "pdf_ta")
            assert pdf_ta_doc["pdf_engine"] == "libreoffice"
            r_pdf_ta = await client.get(
                f"/v1/documents/{pdf_ta_doc['document_id']}",
                headers={"Authorization": f"Bearer {legal_approver_tok}"},
            )
            assert r_pdf_ta.status_code == 200
            ta_extracted = "\n".join(
                (p.extract_text() or "") for p in PdfReader(io.BytesIO(r_pdf_ta.content)).pages
            )
            tamil_chars = [ch for ch in ta_extracted if "\u0b80" <= ch <= "\u0bff"]
            assert len(tamil_chars) >= 50
            assert "தமிழ்" in ta_extracted
            assert "அறிவிப்பு" in ta_extracted
            assert "79(3)(b)" in ta_extracted
            assert "{{" not in ta_extracted
            assert "}}" not in ta_extracted

            pdf_en_doc = next(d for d in final_docs if d["format"] == "pdf_en")
            assert pdf_en_doc["pdf_engine"] == "libreoffice"
            r_pdf_en = await client.get(
                f"/v1/documents/{pdf_en_doc['document_id']}",
                headers={"Authorization": f"Bearer {legal_approver_tok}"},
            )
            assert r_pdf_en.status_code == 200
            en_extracted = "\n".join(
                (p.extract_text() or "") for p in PdfReader(io.BytesIO(r_pdf_en.content)).pages
            )
            assert "Section 79(3)(b)" in en_extracted
            assert "{{" not in en_extracted

            # 7. STIX 2.1, MISP, XLSX, CSV exports, Daily Report & KPI metrics
            r_stix = await client.get(
                "/v1/exports?format=stix",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_stix.status_code == 200
            stix_bundle = stix2.parse(json.loads(r_stix.text), allow_custom=True)
            assert stix_bundle.type == "bundle"
            # Pending/benign/whitelisted indicators must NOT appear in verified STIX export
            patterns = " ".join(getattr(obj, "pattern", "") for obj in stix_bundle.objects)
            assert f"scam-p7-{tag}.in" in patterns
            assert f"linked-p7-{tag}.in" not in patterns
            assert f"legit-bank-p7-{tag}.in" not in patterns

            r_misp = await client.get(
                "/v1/exports?format=misp",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_misp.status_code == 200
            misp_data = r_misp.json()
            assert "Attribute" in misp_data
            misp_vals = [a["value"] for a in misp_data["Attribute"]]
            assert any(f"scam-p7-{tag}.in" in v for v in misp_vals)
            assert not any(f"legit-bank-p7-{tag}.in" in v for v in misp_vals)

            r_xlsx = await client.get(
                "/v1/exports?format=xlsx",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_xlsx.status_code == 200
            wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
            assert "FRD_C_Export" in wb.sheetnames

            r_daily = await client.get(
                "/v1/reports/daily?format=json",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_daily.status_code == 200
            assert r_daily.json()["total_indicators"] >= 4

            r_kpi = await client.get(
                "/v1/metrics/kpi",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_kpi.status_code == 200
            assert "g4_evidence_hashed_rate" in r_kpi.json()

            # 8. Config management + placeholder validation + rollback (CFG-1..3, NTC-8)
            r_bad_tpl = await client.put(
                "/v1/config/notice_templates",
                json={
                    "version_tag": f"bad-{tag}",
                    "payload": {"template_text": "Only {{ notice_no }} missing rest"},
                },
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_bad_tpl.status_code == 422

            r_cfg1 = await client.put(
                "/v1/config/monitoring_tiers",
                json={
                    "version_tag": f"v1-{tag}",
                    "payload": {"critical_hours": 6, "high_hours": 24},
                },
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_cfg1.status_code == 200

            r_rb = await client.post(
                "/v1/config/monitoring_tiers/rollback",
                json={"target_version_tag": f"v1-{tag}"},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_rb.status_code == 200
            assert r_rb.json()["rolled_back_to"] == f"v1-{tag}"

            # Check DB state for Action
            async with app_sm() as verify_sess:
                act_row = (
                    await verify_sess.execute(
                        select(Action).where(Action.id == uuid4().__class__(action_id))
                    )
                ).scalar_one()
                assert act_row.status == "final"
                assert act_row.approved_by == "usr-legal-approver-p7"
    finally:
        app.dependency_overrides.clear()
        async with app_sm() as cleanup:
            for model, col, vals in (
                (ConfigVersion, ConfigVersion.version_tag, [f"v1-{tag}"]),
                (Indicator, Indicator.id, [ind_fraud, ind_linked, ind_wl, ind_low, ind_low_peer]),
                (Cluster, Cluster.id, [cid]),
            ):
                rows = (await cleanup.execute(select(model).where(col.in_(vals)))).scalars().all()
                for row in rows:
                    await cleanup.delete(row)
            # Clean up rollback config rows created with dynamic timestamp tag
            rb_rows = (
                (
                    await cleanup.execute(
                        select(ConfigVersion).where(
                            ConfigVersion.config_type == "monitoring_tiers",
                            ConfigVersion.version_tag.like(f"v1-{tag}%"),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for row in rb_rows:
                await cleanup.delete(row)
            # Clean benign propagation observation if any
            obs_rows = (
                (
                    await cleanup.execute(
                        select(Observation).where(
                            Observation.indicator_id.in_(
                                [ind_fraud, ind_linked, ind_low, ind_low_peer]
                            )
                        )
                    )
                )
                .scalars()
                .all()
            )
            for row in obs_rows:
                await cleanup.delete(row)
            await cleanup.commit()
