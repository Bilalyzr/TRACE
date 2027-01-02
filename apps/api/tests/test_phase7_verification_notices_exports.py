"""Integration tests for Phase 7 Verification, Sec 79(3)(b) Notices, Exports & Config APIs."""

from __future__ import annotations

import asyncio
import csv
import importlib.util
import io
import json
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import openpyxl
import pytest
import stix2
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from docx import Document as DocxDocument
from pypdf import PdfReader
from sqlalchemy import select, text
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
from trace_api.db.crypto import encrypt_pii
from trace_api.db.models import Complaint, IngestBatch, Mention, Verification
from trace_api.main import app
from trace_api.routes.evidence import capture_index
from trace_connectors.mock_blacklist import MockBlacklistConnector
from trace_connectors.mock_domain import MockDomainConnector

from trace_domain import IndicatorType
from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest

_SEED_SPEC = importlib.util.spec_from_file_location(
    "seed_syn_fixture",
    Path(__file__).resolve().parent / "fixtures" / "seed_syn.py",
)
assert _SEED_SPEC is not None and _SEED_SPEC.loader is not None
_SEED_MOD = importlib.util.module_from_spec(_SEED_SPEC)
_SEED_SPEC.loader.exec_module(_SEED_MOD)
SYN_001 = _SEED_MOD.SYN_001
seed_synthetic_fixtures = _SEED_MOD.seed_synthetic_fixtures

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
    unit: str = "cyber-chennai",
    district: str = "chennai",
    auth_age_s: int | None = 10,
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
            **({"auth_time": now - auth_age_s} if auth_age_s is not None else {}),
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": district,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-p7"},
    )


@pytest.mark.asyncio
async def test_phase7_verification_notices_exports_and_config_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
        complaint_id = uuid4()
        sess.add(
            Complaint(
                id=complaint_id,
                victim_pii_enc=await encrypt_pii(sess, "synthetic-private"),
                external_ref=f"NCRP-{tag}",
                ncrp_id=f"NCRP-{tag}",
                unit="cyber-chennai",
                district="chennai",
            )
        )
        await sess.flush()
        sess.add(Mention(complaint_id=complaint_id, indicator_id=ind_fraud, mention_role="suspect"))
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
        key = Ed25519PrivateKey.generate()
        monkeypatch.setenv(
            "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", key.public_key().public_bytes_raw().hex()
        )
        store = WORMStore()
        job = uuid4()
        url = f"https://scam-p7-{tag}.in/invest"
        cap = Capture(
            id=cap_id,
            indicator_id=ind_fraud,
            job_id=job,
            target_url=url,
            final_url=url,
            http_status=200,
        )
        sess.add(cap)
        await sess.flush()
        content = store.write_bytes(b"synthetic desktop", namespace="evidence", ext="png")
        entry = EvidenceArtifactEntry(
            artifact_type="screenshot_desktop_full",
            filename="desktop.png",
            sha256=content.sha256,
            size_bytes=content.size_bytes,
            storage_key=content.storage_key,
        )
        signed = build_and_sign_manifest(
            capture_id=cap_id,
            job_id=job,
            target_url=url,
            final_url=url,
            artefacts=[entry],
            private_key=key,
        )
        manifest = store.write_bytes(
            signed.model_dump_json().encode(), namespace="evidence", ext="json"
        )
        for kind, value in [(entry.artifact_type, content), ("manifest", manifest)]:
            sess.add(
                Artifact(
                    capture_id=cap_id,
                    artifact_type=kind,
                    sha256=value.sha256,
                    size_bytes=value.size_bytes,
                    storage_uri=value.storage_uri,
                    quarantine_status="clean",
                )
            )
        sess.add_all(
            [
                Assessment(
                    id=ass_fraud,
                    indicator_id=ind_fraud,
                    capture_id=cap_id,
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

    async with app_sm() as integrity_session:
        capture = await integrity_session.get(Capture, cap_id)
        assert capture
        assert (await capture_index(integrity_session, capture))["capture_id"] == str(cap_id)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            analyst = {"Authorization": f"Bearer {analyst_tok}"}
            supervisor = {"Authorization": f"Bearer {sup_verifier_tok}"}
            outside = _token(rsa_priv, user_id="other", role="supervisor", district="elsewhere")
            other_scope = {"Authorization": f"Bearer {outside}"}
            path = "/v1/complaints/search"
            reference = {"reference": f"NCRP-{tag}"}
            found = await client.post(path, json=reference, headers=analyst)
            assert found.status_code == 200 and found.headers["cache-control"] == "no-store"
            assert (
                "synthetic-private" not in found.text and reference["reference"] not in found.text
            )
            item = found.json()["items"][0]
            assert item["id"] == str(complaint_id) and item["indicator_ids"] == [str(ind_fraud)]
            missing = await client.post(path, json={"reference": "not-found"}, headers=analyst)
            hidden = await client.post(path, json=reference, headers=other_scope)
            assert hidden.status_code == missing.status_code == 200
            assert hidden.json() == missing.json() == {"items": [], "truncated": False}
            reveal = f"/v1/complaints/{complaint_id}/victim-pii"
            for denied_headers in (analyst, other_scope):
                assert (await client.get(reveal, headers=denied_headers)).status_code == 403
            revealed = await client.get(reveal, headers=supervisor)
            assert revealed.json() == {"victim_pii": "synthetic-private"}
            assert revealed.headers["cache-control"] == "no-store"
            async with app_sm() as audit:
                event = await audit.scalar(
                    text("""SELECT details FROM audit_event
                    WHERE action='complaint:decrypt' AND object_ref=:ref"""),
                    {"ref": f"complaint:{complaint_id}"},
                )
                assert event == {"available": True}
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
            assert rec_json["website_type_ai"] is None
            assert rec_json["fraud_type_ai"] == "investment_trading_scam"
            assert rec_json["fraud_type_verified"] is None
            assert rec_json["evidence_available"] is True

            r_tl = await client.get(
                f"/v1/indicators/{ind_fraud}/timeline",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_tl.status_code == 200
            assert len(r_tl.json()["events"]) >= 1

            r_recol = await client.post(
                f"/v1/indicators/{ind_linked}/recollect",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_recol.status_code == 202, r_recol.text
            status_path = "/v1/operations/" + r_recol.json()["job_id"]
            tracked = await client.get(status_path, headers=analyst)
            assert tracked.status_code == 200
            assert tracked.json()["events"][0]["stage"] == "queued"
            assert not tracked.json()["terminal"]
            assert (await client.get(status_path, headers=other_scope)).status_code == 404
            assert (
                await client.post(f"/v1/indicators/{ind_linked}/recollect", headers=other_scope)
            ).status_code == 403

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
                    "supporting_evidence_ids": [content.sha256],
                },
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_ver.status_code == 200, r_ver.text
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

            check = await client.post(
                f"/v1/actions/{ind_fraud}/preflight",
                json={"justification_facts": "dummy"},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert check.status_code == 200
            assert len(check.json()["fields"]) == 20 and not check.json()["ready"]
            # A prior decision on the same verification is no longer effective after expiry.
            vid = r_ver.json()["verification_id"]
            async with app_sm() as whitelist:
                await whitelist.execute(
                    text("UPDATE assessment SET whitelisted_conflict=true WHERE id=:id"),
                    {"id": ass_fraud},
                )
                await whitelist.execute(
                    text("""INSERT INTO notice_decision
                    (assessment_id,verification_id,verifier,approver,reason,decided_at)
                    VALUES (:id,:vid,'usr-sup-verifier-p7','old-supervisor','expired review',
                    now() - interval '25 hours')"""),
                    {"id": ass_fraud, "vid": vid},
                )
                await whitelist.commit()
            result = await client.get(
                f"/v1/indicators/{ind_fraud}", headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            assert result.json()["override_id"] is None
            assert result.json()["blockers"] == ["whitelist"]
            override = f"/v1/assessments/{ass_fraud}/whitelist-override"
            request_body = {
                "reason": "Independent review of whitelist conflict",
                "verification_id": vid,
            }
            assert (
                await client.post(
                    override,
                    json=request_body,
                    headers={"Authorization": f"Bearer {sup_verifier_tok}"},
                )
            ).status_code == 403
            independent = _token(rsa_priv, user_id="other-supervisor", role="supervisor")
            override_headers = {"Authorization": f"Bearer {independent}"}
            assert (
                await client.post(
                    override, json={**request_body, "reason": "     "}, headers=override_headers
                )
            ).status_code == 422
            assert (
                await client.post(override, json=request_body, headers=override_headers)
            ).status_code == 200
            assert (
                await client.post(override, json=request_body, headers=override_headers)
            ).status_code == 409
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
            assert len(r_draft.json()["documents"]) == 6

            # 6. Four-eyes: verifier usr-sup-verifier-p7 gets 403 on approve
            r_same_user = await client.post(
                f"/v1/actions/{action_id}/approve",
                json={
                    "version": r_draft.json()["version"],
                    "final_remarks": "Trying self-approval",
                },
                headers={"Authorization": f"Bearer {sup_verifier_tok}"},
            )
            assert r_same_user.status_code == 403

            version = r_draft.json()["version"]
            headers = {"Authorization": f"Bearer {legal_approver_tok}"}
            endpoint = f"/v1/actions/{action_id}/approve"
            decision = {
                "version": version,
                "final_remarks": "Confirmed against the saved evidence.",
            }
            pending = await client.get("/v1/notices/pending?limit=1", headers=headers)
            assert pending.status_code == 200, pending.text
            assert pending.json()["items"][0]["version"] == version
            other = _token(rsa_priv, user_id="district-b", role="legal_reviewer", district="other")
            other_headers = {"Authorization": f"Bearer {other}"}
            assert (await client.get("/v1/notices/pending", headers=other_headers)).json()[
                "count"
            ] == 0
            assert (
                await client.post(endpoint, json=decision, headers=other_headers)
            ).status_code == 403
            assert (
                await client.post(
                    endpoint, json={**decision, "version": str(uuid4())}, headers=headers
                )
            ).status_code == 409
            for age in (3600, None, -600):
                expired = _token(rsa_priv, user_id="expired", role="legal_reviewer", auth_age_s=age)
                denied = await client.post(
                    endpoint, json=decision, headers={"Authorization": f"Bearer {expired}"}
                )
                assert denied.status_code in (401, 403)
            async with app_sm() as changed:
                newer = Assessment(
                    id=uuid4(),
                    indicator_id=ind_fraud,
                    unit="cyber-chennai",
                    district="chennai",
                    fraud_category="other_cyber_fraud",
                )
                changed.add(newer)
                await changed.commit()
                assert (
                    await client.post(endpoint, json=decision, headers=headers)
                ).status_code == 409
                await changed.delete(newer)
                await changed.commit()
            results = await asyncio.gather(
                *(client.post(endpoint, json=decision, headers=headers) for _ in range(2))
            )
            assert sorted(r.status_code for r in results) == [200, 409], [r.text for r in results]
            r_approve = next(r for r in results if r.status_code == 200)
            saved = await client.get(f"/v1/notices/{action_id}", headers=headers)
            assert saved.json()["status"] == "final"
            assert saved.json()["version"] == version
            assert saved.json()["documents"] == r_draft.json()["documents"]
            app_json = r_approve.json()
            assert app_json["status"] == "final"
            assert app_json["approved_by"] == "usr-legal-approver-p7"
            final_docs = app_json["documents"]
            assert len(final_docs) == 6

            # Verify DOCX + EN & TA PDFs: Tamil script and no placeholders.
            annex_doc = next(d for d in final_docs if d["format"] == "annex_json")
            annex_url = "/v1/documents/" + annex_doc["document_id"]
            annex = await client.get(annex_url, headers=headers)
            assert annex.status_code == 200 and annex.headers["content-type"] == "application/json"
            assert (
                annex.json()["version"] == version
                and annex.json()["capture"]["manifest_sha256"] == manifest.sha256
            )
            assert {a["sha256"] for a in annex.json()["capture"]["artifacts"]} == {
                manifest.sha256,
                content.sha256,
            }
            assert len(annex.json()["documents"]) == 5
            assert "storage_uri" not in annex.text and "storage_key" not in annex.text
            assert (await client.get(annex_url, headers=other_headers)).status_code == 403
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
            # LibreOffice uses PDF ActualText for complex Tamil glyph clusters.
            # Poppler supports those clusters; keep the reader for local hosts without it.
            if pdftotext := shutil.which("pdftotext"):
                ta_extracted = subprocess.run(  # noqa: S603
                    [pdftotext, "-enc", "UTF-8", "-", "-"],
                    input=r_pdf_ta.content,
                    capture_output=True,
                    check=True,
                    timeout=30,
                ).stdout.decode("utf-8")
            else:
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

            # A notice override does not grant permission to export a conflicted indicator.
            restricted = await client.get(
                "/v1/exports?format=stix", headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            assert restricted.status_code == 200 and f"scam-p7-{tag}.in" not in restricted.text
            async with app_sm() as whitelist:
                await whitelist.execute(
                    text("UPDATE assessment SET whitelisted_conflict=false WHERE id=:id"),
                    {"id": ass_fraud},
                )
                await whitelist.commit()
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
            assert r_kpi.json()["g1_baseline_minutes"] == 30
            assert r_kpi.json()["total_indicators"] >= 4

            # Unknown district cannot see the seeded district's inventory or evidence.
            outside = _token(
                rsa_priv,
                user_id="outside-p7",
                role="analyst",
                unit="lab",
                district="outside",
            )
            outside_headers = {"Authorization": f"Bearer {outside}"}
            for path in (f"/v1/indicators/{ind_fraud}", f"/v1/indicators/{ind_fraud}/timeline"):
                denial = await client.get(path, headers=outside_headers)
                assert denial.status_code == 403
            empty_kpi = await client.get("/v1/metrics/kpi", headers=outside_headers)
            assert empty_kpi.status_code == 200
            assert empty_kpi.json()["total_indicators"] == 0
            assert empty_kpi.json()["g3_sla_ratio"] is None
            assert empty_kpi.json()["g4_evidence_hashed_rate"] is None
            for fmt in ("csv", "stix", "misp"):
                export = await client.get(f"/v1/exports?format={fmt}", headers=outside_headers)
                assert export.status_code == 200
                assert f"scam-p7-{tag}.in" not in export.text
            outside_xlsx = await client.get("/v1/exports?format=xlsx", headers=outside_headers)
            assert outside_xlsx.status_code == 200
            outside_book = openpyxl.load_workbook(io.BytesIO(outside_xlsx.content))
            assert outside_book.active.max_row == 1

            config_headers = {"Authorization": f"Bearer {cfg_tok}"}
            history = await client.get("/v1/config/rulesets", headers=config_headers)
            assert history.status_code == 200
            yaml_content = history.json()["default_ruleset"]["yaml_content"]
            assert yaml_content
            preview = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": yaml_content},
                headers=config_headers,
            )
            assert preview.status_code == 200
            refused = await client.post(
                "/v1/config/rulesets/rollback",
                json={"target_version_tag": history.json()["default_ruleset"]["version"]},
                headers=config_headers,
            )
            assert refused.status_code == 409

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
            await cleanup.execute(
                text("DELETE FROM workflow_operation WHERE indicator_id=:id"), {"id": ind_linked}
            )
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


@pytest.mark.asyncio
async def test_b76_kpi_accepted_operations_cohort() -> None:
    """Only completed human reviews within the rolling cohort meet the SLA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    scope = "kpi-" + uuid4().hex[:12]
    token = _token(key, user_id="supervisor-kpi", role="supervisor", unit="lab", district=scope)
    indicator_id = uuid4()
    sessions = get_app_sessionmaker()
    now = datetime.now(UTC)
    try:
        async with sessions.begin() as session:
            session.add(
                Indicator(
                    id=indicator_id,
                    indicator_type="url",
                    canonical_value=f"https://{scope}.test/",
                    unit="lab",
                    district=scope,
                )
            )
            await session.flush()
            for state, age, minutes in (
                ("completed", 1, 10),
                ("completed", 1, 240),
                ("completed", 1, 241),
                ("review", 1, None),
                ("failed", 1, None),
                ("completed", 31, 5),
            ):
                created = now - timedelta(days=age)
                operation_id, assessment_id = uuid4(), None
                if minutes is not None:
                    assessment_id = uuid4()
                    session.add(
                        Assessment(
                            id=assessment_id,
                            indicator_id=indicator_id,
                            unit="lab",
                            district=scope,
                            fraud_category="other_cyber_fraud",
                            verification_status="confirmed",
                        )
                    )
                    await session.flush()
                    session.add(
                        Verification(
                            assessment_id=assessment_id,
                            verifier_id="supervisor-kpi",
                            decision="confirmed",
                            verified_at=created + timedelta(minutes=minutes),
                        )
                    )
                await session.execute(
                    text("""INSERT INTO workflow_operation
                    (id, logical_key, indicator_id, provenance, state, created_at, assessment_id)
                    VALUES (:id, :key, :indicator, 'batch', :state, :created, :assessment)"""),
                    {
                        "id": operation_id,
                        "key": str(operation_id),
                        "indicator": indicator_id,
                        "state": state,
                        "created": created,
                        "assessment": assessment_id,
                    },
                )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.get(
                "/v1/metrics/kpi", headers={"Authorization": f"Bearer {token}"}
            )
        assert response.status_code == 200
        kpi = response.json()
        assert kpi["g3_sla_eligible"] == 5
        assert kpi["g3_sla_met"] == 2
        assert kpi["g3_sla_pending"] == 1
        assert kpi["g3_sla_ratio"] == 0.4
        assert kpi["g1_completed_investigations"] == 3
        assert kpi["g1_estimated_minutes_saved"] == -401
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            await cleanup.execute(
                text("DELETE FROM workflow_operation WHERE indicator_id=:id"), {"id": indicator_id}
            )
            indicator = await cleanup.get(Indicator, indicator_id)
            if indicator is not None:
                await cleanup.delete(indicator)


@pytest.mark.asyncio
async def test_en01_mock_domain_connector_and_consolidated_fields() -> None:
    """EN-01: MockDomainConnector returns syn001 fixture & GET /indicators/{id} exposes age."""
    conn = MockDomainConnector()
    obs = await conn.lookup(IndicatorType.DOMAIN, "syn001.example.in")
    assert obs.matched is True
    assert isinstance(obs.details["domain_age_days"], int)
    assert len(obs.details["ips"]) > 0

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    tok = _token(key, user_id="usr-anl-en01", role="analyst", unit="cyber-chennai")

    sessions = get_app_sessionmaker()
    ids: dict[str, Any] = {}
    try:
        async with sessions.begin() as sess:
            ids = await seed_synthetic_fixtures(sess, unit="cyber-chennai", district="chennai")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                f"/v1/indicators/{ids['syn001_indicator_id']}",
                headers={"Authorization": f"Bearer {tok}"},
            )
        assert resp.status_code == 200
        rec = resp.json()
        assert isinstance(rec["domain_age_days"], int)
        assert len(rec["hosting_ips"]) > 0
        # B(e): DNS/registration fields exposed in the consolidated record
        assert rec["mx_records"] == ["mail.syn001.example.in"]
        assert "ns1.bigrock.in" in rec["nameservers"]
        assert rec["registrar"] == "BigRock Solutions Pvt Ltd"
        assert rec["fraud_type_ai"] == SYN_001["fraud_category"]
        assert rec["website_type_ai"] == "job_portal"
        assert rec["website_type_ai"] != rec["fraud_type_ai"]
        assert isinstance(rec["payment_gateway"], str)
        assert rec["payment_gateway"] == "Not Identified"
        assert rec["blacklist_source"] == "internal_ccw"
    finally:
        app.dependency_overrides.clear()
        if ids:
            async with sessions.begin() as cleanup:
                for k in (
                    "syn001_indicator_id",
                    "syn002_indicator_id",
                    "syn_oracle_indicator_id",
                    "shared_reported_id",
                ):
                    row = await cleanup.get(Indicator, ids[k])
                    if row is not None:
                        await cleanup.delete(row)
                await cleanup.execute(
                    text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": ids["batch_id"]}
                )
                batch = await cleanup.get(IngestBatch, ids["batch_id"])
                if batch is not None:
                    await cleanup.delete(batch)


@pytest.mark.asyncio
async def test_ti01_five_blacklist_states_and_source_lookup() -> None:
    """TI-01: all 5 MockBlacklistConnector states map cleanly to status & source."""
    bl = MockBlacklistConnector()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    tok = _token(key, user_id="usr-anl-ti01", role="analyst", unit="cyber-chennai")

    cases = [
        ("pay-scam-confirmed.in", "confirmed_blacklisted", "mock_ccw"),
        ("pay-scam-reported.in", "reported", "mock_ccw"),
        ("pay-scam-suspected.in", "suspected", "mock_urlhaus"),
        ("legitimate-business.in", "not_found", "mock_ccw"),
        ("unresolvable-404-domain.in", "unknown", None),
    ]
    sessions = get_app_sessionmaker()
    seeded_ids: list[Any] = []
    try:
        async with sessions.begin() as sess:
            for domain, exp_state, exp_src in cases:
                obs_res = await bl.lookup(IndicatorType.DOMAIN, domain)
                assert obs_res.details["blacklist_state"] == exp_state
                iid = uuid4()
                seeded_ids.append((iid, exp_state, exp_src))
                sess.add(
                    Indicator(
                        id=iid,
                        indicator_type="domain",
                        canonical_value=f"{iid.hex[:6]}-{domain}",
                        blacklist_status=exp_state,
                        unit="cyber-chennai",
                        district="chennai",
                    )
                )
                await sess.flush()
                if exp_state != "unknown":
                    sess.add(
                        Observation(
                            indicator_id=iid,
                            source=obs_res.source_name,
                            observation_type="blacklist",
                            payload=obs_res.details,
                        )
                    )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            for iid, exp_state, exp_src in seeded_ids:
                resp = await client.get(
                    f"/v1/indicators/{iid}",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                assert resp.status_code == 200
                body = resp.json()
                assert body["blacklist_status"] == exp_state
                assert body["blacklist_source"] == exp_src
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            for iid, _, _ in seeded_ids:
                row = await cleanup.get(Indicator, iid)
                if row is not None:
                    await cleanup.delete(row)


@pytest.mark.asyncio
async def test_no02_blocked_notice_states_return_non_200(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NO-02: all 7 pre-generation blocks fail and leave zero Action/Document/WORM artifacts."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    analyst_tok = _token(key, user_id="usr-anl-no02", role="analyst", unit="cyber-chennai")
    unauth_tok = _token(key, user_id="usr-cfg-no02", role="config_admin", unit="cyber-chennai")

    ed_key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", ed_key.public_key().public_bytes_raw().hex()
    )
    worm_root = tmp_path / "worm-no02"
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(worm_root))
    empty_tpl_dir = tmp_path / "empty-templates"
    empty_tpl_dir.mkdir(parents=True, exist_ok=True)

    sessions = get_app_sessionmaker()
    created_ids: list[Any] = []
    batch_id = uuid4()

    async def _seed_signed_capture_with_art(
        sess: Any, *, iid: Any, url: str, cap_ts: datetime
    ) -> tuple[Any, str]:
        store = WORMStore()
        cap_id = uuid4()
        job_id = uuid4()
        shot = store.write_bytes(b"\x89PNG\r\n\x1a\nfake-shot", namespace="evidence", ext="png")
        manifest = build_and_sign_manifest(
            capture_id=cap_id,
            job_id=job_id,
            target_url=url,
            final_url=url,
            artefacts=[
                EvidenceArtifactEntry(
                    artifact_type="screenshot_desktop",
                    filename="desktop.png",
                    sha256=shot.sha256,
                    size_bytes=shot.size_bytes,
                    storage_key=shot.storage_key,
                )
            ],
            private_key=ed_key,
            captured_at=cap_ts,
        )
        m_stored = store.write_bytes(
            manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
        )
        sess.add(
            Capture(
                id=cap_id,
                indicator_id=iid,
                job_id=job_id,
                target_url=url,
                final_url=url,
                http_status=200,
                captured_at=cap_ts,
            )
        )
        await sess.flush()
        sess.add_all(
            [
                Artifact(
                    id=uuid4(),
                    capture_id=cap_id,
                    artifact_type="screenshot_desktop",
                    sha256=shot.sha256,
                    size_bytes=shot.size_bytes,
                    storage_uri=shot.storage_uri,
                    quarantine_status="clean",
                ),
                Artifact(
                    id=uuid4(),
                    capture_id=cap_id,
                    artifact_type="manifest",
                    sha256=m_stored.sha256,
                    size_bytes=m_stored.size_bytes,
                    storage_uri=m_stored.storage_uri,
                    quarantine_status="clean",
                ),
            ]
        )
        await sess.flush()
        return cap_id, shot.sha256

    def _worm_file_count() -> int:
        return sum(1 for p in worm_root.rglob("*") if p.is_file()) if worm_root.exists() else 0

    try:
        t0 = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
        async with sessions.begin() as sess:
            sess.add(
                IngestBatch(
                    id=batch_id,
                    source_name="no02.csv",
                    unit="cyber-chennai",
                    district="chennai",
                    file_sha256="a" * 64,
                    storage_uri="worm://evidence/aa/no02.csv",
                    mapping_profile="ncrp_standard",
                    schema_confirmed=True,
                    record_count=2,
                    accepted_count=2,
                    rejected_count=0,
                    duplicate_count=0,
                    status="completed",
                    created_by="usr-sup-no02",
                )
            )
            await sess.flush()

            # 0: pending, 1: rejected, 2: benign, 3: confirmed (no evidence)
            for idx, vstatus in enumerate(
                ("pending", "rejected", "benign_false_positive", "confirmed")
            ):
                iid = uuid4()
                created_ids.append(iid)
                sess.add(
                    Indicator(
                        id=iid,
                        indicator_type="url",
                        canonical_value=f"https://no02-{idx}-{iid.hex[:6]}.in/",
                        unit="cyber-chennai",
                        district="chennai",
                    )
                )
                await sess.flush()
                ass_row = Assessment(
                    id=uuid4(),
                    indicator_id=iid,
                    fraud_category="job_recruitment_scam",
                    risk_score=75.0,
                    verification_status=vstatus,
                    verified_by="usr-sup-no02" if vstatus == "confirmed" else None,
                    unit="cyber-chennai",
                    district="chennai",
                )
                sess.add(ass_row)
                await sess.flush()
                if vstatus == "confirmed":
                    sess.add(
                        Verification(
                            assessment_id=ass_row.id,
                            verifier_id="usr-sup-no02",
                            decision="confirmed",
                            notes="Confirmed without capture evidence",
                        )
                    )

            # 4: confirmed + valid signed evidence (used for missing-template & unauthorized checks)
            ind_tpl = uuid4()
            created_ids.append(ind_tpl)
            url_tpl = f"https://no02-tpl-{ind_tpl.hex[:6]}.in/"
            sess.add(
                Indicator(
                    id=ind_tpl,
                    indicator_type="url",
                    canonical_value=url_tpl,
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            await sess.flush()
            c_tpl = Complaint(
                id=uuid4(),
                batch_id=batch_id,
                external_ref=f"NCRP-NO02-TPL-{ind_tpl.hex[:6]}",
                ncrp_id=f"NCRP-NO02-TPL-{ind_tpl.hex[:6]}",
                unit="cyber-chennai",
                district="chennai",
            )
            sess.add(c_tpl)
            await sess.flush()
            sess.add(Mention(complaint_id=c_tpl.id, indicator_id=ind_tpl, mention_role="suspect"))
            cap_tpl_id, _ = await _seed_signed_capture_with_art(
                sess, iid=ind_tpl, url=url_tpl, cap_ts=t0
            )
            ass_tpl = Assessment(
                id=uuid4(),
                indicator_id=ind_tpl,
                capture_id=cap_tpl_id,
                fraud_category="job_recruitment_scam",
                risk_score=75.0,
                verification_status="confirmed",
                verified_by="usr-sup-no02",
                unit="cyber-chennai",
                district="chennai",
            )
            sess.add(ass_tpl)
            await sess.flush()
            sess.add(
                Verification(
                    assessment_id=ass_tpl.id,
                    capture_id=cap_tpl_id,
                    verifier_id="usr-sup-no02",
                    decision="confirmed",
                    notes="Confirmed",
                )
            )

            # 5: confirmed + newer capture after assessment.capture_id (stale verification)
            ind_stale = uuid4()
            created_ids.append(ind_stale)
            url_stale = f"https://no02-stale-{ind_stale.hex[:6]}.in/"
            sess.add(
                Indicator(
                    id=ind_stale,
                    indicator_type="url",
                    canonical_value=url_stale,
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            await sess.flush()
            c_stale = Complaint(
                id=uuid4(),
                batch_id=batch_id,
                external_ref=f"NCRP-NO02-STL-{ind_stale.hex[:6]}",
                ncrp_id=f"NCRP-NO02-STL-{ind_stale.hex[:6]}",
                unit="cyber-chennai",
                district="chennai",
            )
            sess.add(c_stale)
            await sess.flush()
            sess.add(
                Mention(complaint_id=c_stale.id, indicator_id=ind_stale, mention_role="suspect")
            )
            cap_old_id, _ = await _seed_signed_capture_with_art(
                sess, iid=ind_stale, url=url_stale, cap_ts=t0
            )
            await _seed_signed_capture_with_art(
                sess, iid=ind_stale, url=url_stale, cap_ts=t0 + timedelta(hours=3)
            )
            ass_stale = Assessment(
                id=uuid4(),
                indicator_id=ind_stale,
                capture_id=cap_old_id,
                fraud_category="job_recruitment_scam",
                risk_score=75.0,
                verification_status="confirmed",
                verified_by="usr-sup-no02",
                unit="cyber-chennai",
                district="chennai",
            )
            sess.add(ass_stale)
            await sess.flush()
            sess.add(
                Verification(
                    assessment_id=ass_stale.id,
                    capture_id=cap_old_id,
                    verifier_id="usr-sup-no02",
                    decision="confirmed",
                    notes="Confirmed against older capture",
                )
            )

        # Snapshot counts BEFORE attempting all 7 blocked draft requests.
        async with sessions() as snap_s:
            actions_before = int(await snap_s.scalar(text("SELECT count(*) FROM action")) or 0)
            docs_before = int(await snap_s.scalar(text("SELECT count(*) FROM document")) or 0)
        worm_before = _worm_file_count()

        valid_facts = "Confirmed job fraud site soliciting registration fee via UPI."
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Blocks 1-4: pending, rejected, benign, missing evidence
            for iid in created_ids[:4]:
                resp = await client.post(
                    f"/v1/actions/{iid}/notice",
                    json={
                        "language": "en",
                        "addressee_kind": "registrar",
                        "justification_facts": valid_facts,
                    },
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                )
                assert resp.status_code == 409

            # Block 5: missing approved template
            monkeypatch.setenv("TRACE_TEMPLATES_DIR", str(empty_tpl_dir))
            pf_tpl = await client.post(
                f"/v1/actions/{ind_tpl}/preflight",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": valid_facts,
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert pf_tpl.status_code == 200
            assert "template" in pf_tpl.json()["blockers"]
            assert pf_tpl.json()["ready"] is False

            tpl_resp = await client.post(
                f"/v1/actions/{ind_tpl}/notice",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": valid_facts,
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert tpl_resp.status_code == 422
            monkeypatch.delenv("TRACE_TEMPLATES_DIR", raising=False)

            # Block 6: unauthorized user
            unauth_resp = await client.post(
                f"/v1/actions/{ind_tpl}/notice",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": valid_facts,
                },
                headers={"Authorization": f"Bearer {unauth_tok}"},
            )
            assert unauth_resp.status_code == 403

            # Block 7: materially stale verification
            stale_resp = await client.post(
                f"/v1/actions/{ind_stale}/notice",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": valid_facts,
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert stale_resp.status_code == 403
            assert "stale" in stale_resp.text.lower()

        async with sessions() as snap_after:
            actions_after = int(await snap_after.scalar(text("SELECT count(*) FROM action")) or 0)
            docs_after = int(await snap_after.scalar(text("SELECT count(*) FROM document")) or 0)
        assert actions_after == actions_before
        assert docs_after == docs_before
        assert _worm_file_count() == worm_before
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            for iid in created_ids:
                row = await cleanup.get(Indicator, iid)
                if row is not None:
                    await cleanup.delete(row)
            await cleanup.execute(
                text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": batch_id}
            )
            b_row = await cleanup.get(IngestBatch, batch_id)
            if b_row is not None:
                await cleanup.delete(b_row)


@pytest.mark.asyncio
async def test_out01_section_c_24_fields_and_insufficient_evidence_states() -> None:
    """OUT-01: all 24 Section C fields match identically across DB, API, CSV, and XLSX."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    sup_tok = _token(key, user_id="usr-sup-out01", role="supervisor", unit="cyber-chennai")

    sessions = get_app_sessionmaker()
    ids: dict[str, Any] = {}
    empty_iid = uuid4()
    formula_remark = "=SUM(1,1) Synthetic evidence reviewed"
    try:
        async with sessions.begin() as sess:
            ids = await seed_synthetic_fixtures(sess, unit="cyber-chennai", district="chennai")
            sess.add(
                Indicator(
                    id=empty_iid,
                    indicator_type="url",
                    canonical_value=f"https://unassessed-{empty_iid.hex[:6]}.example.in/",
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            # State (a): reset SYN-ORACLE to pre-review pending so we verify pre & post review.
            oracle_ass = await sess.get(Assessment, ids["syn_oracle_assessment_id"])
            assert oracle_ass is not None
            oracle_ass.verification_status = "pending"
            oracle_ass.verified_by = None
            await sess.execute(
                text("DELETE FROM verification WHERE assessment_id = :aid"),
                {"aid": ids["syn_oracle_assessment_id"]},
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r1 = await client.get(
                f"/v1/indicators/{ids['syn001_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r1.status_code == 200
            rec1 = r1.json()
            for field in (
                "complaint_ids",
                "url",
                "final_url",
                "domain",
                "website_type_ai",
                "fraud_type_ai",
                "fraud_type_verified",
                "registry_status",
                "blacklist_status",
                "blacklist_source",
                "domain_age_days",
                "registrar",
                "hosting_ips",
                "hosting_provider",
                "payment_modes",
                "payment_gateway",
                "beneficiary_information",
                "anonymous_transfer",
                "illegal_unauthorised_gateway",
                "suspicious_payment_indicator",
                "payment_red_flags",
                "website_red_flags",
                "payment_risk_percentage",
                "red_flag_percentage",
                "applicable_criteria_count",
                "raw_red_flag_percentage",
                "weighted_risk_score",
                "risk_level",
                "ai_confidence",
                "evidence_available",
                "human_verification_status",
                "reviewer_remarks",
                "action_recommended",
                "captured_at",
            ):
                assert field in rec1
            assert rec1["captured_at"] == "2027-01-01T10:00:00Z"

            # State (a): SYN-ORACLE pre-review
            r_pre = await client.get(
                f"/v1/indicators/{ids['syn_oracle_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_pre.status_code == 200
            pre = r_pre.json()
            assert pre["human_verification_status"] == "pending"
            assert pre["fraud_type_verified"] is None
            assert pre["risk_level"] == "high"
            assert pre["red_flag_percentage"] == 60.0
            assert pre["raw_red_flag_percentage"] == 50.0
            assert pre["captured_at"] == "2027-01-01T10:00:00Z"

            # Transition SYN-ORACLE to State (b): confirmed post-review with formula-prefixed note
            ver_resp = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ids["syn_oracle_assessment_id"]),
                    "decision": "confirmed",
                    "final_category": "job_recruitment_scam",
                    "remarks": formula_remark,
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert ver_resp.status_code == 200, ver_resp.text

            r_oracle = await client.get(
                f"/v1/indicators/{ids['syn_oracle_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_oracle.status_code == 200
            rec_oracle = r_oracle.json()
            assert rec_oracle["human_verification_status"] == "confirmed"
            assert rec_oracle["fraud_type_verified"] == "job_recruitment_scam"
            assert rec_oracle["reviewer_remarks"] == formula_remark
            assert rec_oracle["risk_level"] == "high"
            assert rec_oracle["red_flag_percentage"] == 60.0
            assert rec_oracle["website_type_ai"] == "job_portal"
            assert rec_oracle["fraud_type_ai"] == "job_fraud"
            assert rec_oracle["fraud_type_ai"] != rec_oracle["website_type_ai"]
            assert rec_oracle["blacklist_status"] == "not_found"
            assert rec_oracle["captured_at"] == "2027-01-01T10:00:00Z"
            assert isinstance(rec_oracle["domain_age_days"], int)

            # State (c): SYN-002 unavailable capture
            r2 = await client.get(
                f"/v1/indicators/{ids['syn002_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r2.status_code == 200
            rec2 = r2.json()
            assert rec2["risk_level"] == "unknown"
            assert rec2["red_flag_percentage"] is None
            assert rec2["raw_red_flag_percentage"] is None
            assert rec2["failure_code"] == "page_unavailable"
            assert rec2["captured_at"] == "2027-01-01T10:00:00Z"

            # Unassessed indicator has null score and unknown risk_level
            r3 = await client.get(
                f"/v1/indicators/{empty_iid}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r3.status_code == 200
            rec3 = r3.json()
            assert rec3["risk_level"] == "unknown"
            assert rec3["red_flag_percentage"] is None
            assert rec3["payment_risk_percentage"] is None

            # Verify CSV and XLSX parity across all canonical Section C fields
            exp_csv = await client.get(
                "/v1/exports?format=csv",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert exp_csv.status_code == 200
            csv_rows = {
                row["indicator_id"]: row for row in csv.DictReader(io.StringIO(exp_csv.text))
            }

            exp_xlsx = await client.get(
                "/v1/exports?format=xlsx",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert exp_xlsx.status_code == 200
            wb = openpyxl.load_workbook(io.BytesIO(exp_xlsx.content))
            ws = wb.active
            assert ws is not None
            xlsx_data = list(ws.iter_rows(values_only=True))
            headers_xlsx = [str(c) for c in xlsx_data[0]]
            xlsx_rows = {
                str(dict(zip(headers_xlsx, r, strict=True))["indicator_id"]): {
                    k: ("" if v is None else str(v))
                    for k, v in dict(zip(headers_xlsx, r, strict=True)).items()
                }
                for r in xlsx_data[1:]
            }

            for col in (
                "website_type_ai",
                "fraud_type_ai",
                "fraud_type_verified",
                "registry_status",
                "blacklist_status",
                "blacklist_source",
                "domain_age_days",
                "registrar",
                "hosting_provider",
                "payment_modes",
                "payment_gateway",
                "beneficiary_information",
                "anonymous_transfer",
                "illegal_unauthorised_gateway",
                "suspicious_payment_indicator",
                "payment_risk_percentage",
                "red_flag_percentage",
                "raw_red_flag_percentage",
                "applicable_criteria_count",
                "weighted_risk_score",
                "risk_level",
                "ai_confidence",
                "evidence_available",
                "human_verification_status",
                "reviewer_remarks",
                "action_recommended",
                "captured_at",
            ):
                assert col in headers_xlsx

            oid = str(ids["syn_oracle_indicator_id"])
            sid2 = str(ids["syn002_indicator_id"])
            for row_map in (csv_rows, xlsx_rows):
                orow = row_map[oid]
                assert orow["website_type_ai"] == rec_oracle["website_type_ai"]
                assert orow["fraud_type_ai"] == rec_oracle["fraud_type_ai"]
                assert orow["fraud_type_verified"] == rec_oracle["fraud_type_verified"]
                assert float(orow["red_flag_percentage"]) == rec_oracle["red_flag_percentage"]
                assert float(orow["risk_score"]) == rec_oracle["red_flag_percentage"]
                assert orow["risk_level"] == rec_oracle["risk_level"]
                assert orow["human_verification_status"] == "confirmed"
                assert orow["blacklist_status"] == "not_found"
                assert orow["domain_age_days"] == str(rec_oracle["domain_age_days"])
                assert orow["captured_at"] == "2027-01-01T10:00:00Z"
                # Spreadsheet formula injection MUST be neutralized with leading apostrophe
                assert orow["reviewer_remarks"] == f"'{formula_remark}"

                urow = row_map[sid2]
                assert urow["risk_level"] == "unknown"
                assert urow["red_flag_percentage"] == ""
                assert urow["raw_red_flag_percentage"] == ""
                assert urow["failure_code"] == "page_unavailable"
                assert urow["captured_at"] == "2027-01-01T10:00:00Z"
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            empty_row = await cleanup.get(Indicator, empty_iid)
            if empty_row is not None:
                await cleanup.delete(empty_row)
            if ids:
                for k in (
                    "syn001_indicator_id",
                    "syn002_indicator_id",
                    "syn_oracle_indicator_id",
                    "shared_reported_id",
                ):
                    row = await cleanup.get(Indicator, ids[k])
                    if row is not None:
                        await cleanup.delete(row)
                await cleanup.execute(
                    text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": ids["batch_id"]}
                )
                batch = await cleanup.get(IngestBatch, ids["batch_id"])
                if batch is not None:
                    await cleanup.delete(batch)


@pytest.mark.asyncio
async def test_phase15_rv01_controls_and_bilingual_libreoffice_drafts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Phase 15 RV-01 (6.8.1-6.8.12) & NO-01 (EN+TA DOCX/PDF independent parsing)."""
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    analyst_tok = _token(rsa_priv, user_id="usr-anl-p15", role="analyst")
    sup_tok = _token(rsa_priv, user_id="usr-sup-p15", role="supervisor")
    legal_stale_tok = _token(rsa_priv, user_id="usr-leg-p15", role="legal_reviewer", auth_age_s=900)
    legal_fresh_tok = _token(rsa_priv, user_id="usr-leg-p15", role="legal_reviewer", auth_age_s=5)

    ed_key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", ed_key.public_key().public_bytes_raw().hex()
    )
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path / "worm-p15"))
    monkeypatch.delenv("TRACE_ALLOW_FALLBACK_PDF", raising=False)

    tag = uuid4().hex[:8]
    ind_id = uuid4()
    ass_id = uuid4()
    cap_id = uuid4()
    job_id = uuid4()
    batch_id = uuid4()
    comp_ref = f"SYN-P15-{tag}"
    url = f"https://p15-bilingual-{tag}.example.in/pay"
    cap_ts = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)

    sessions = get_app_sessionmaker()
    shot_sha = ""
    try:
        store = WORMStore()
        shot = store.write_bytes(b"\x89PNG\r\n\x1a\np15-shot", namespace="evidence", ext="png")
        shot_sha = shot.sha256
        manifest = build_and_sign_manifest(
            capture_id=cap_id,
            job_id=job_id,
            target_url=url,
            final_url=url,
            artefacts=[
                EvidenceArtifactEntry(
                    artifact_type="screenshot_desktop",
                    filename="desktop.png",
                    sha256=shot.sha256,
                    size_bytes=shot.size_bytes,
                    storage_key=shot.storage_key,
                )
            ],
            private_key=ed_key,
            captured_at=cap_ts,
        )
        m_stored = store.write_bytes(
            manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
        )

        async with sessions.begin() as sess:
            sess.add(
                IngestBatch(
                    id=batch_id,
                    source_name="p15.csv",
                    unit="cyber-chennai",
                    district="chennai",
                    file_sha256="b" * 64,
                    storage_uri="worm://evidence/bb/p15.csv",
                    mapping_profile="ncrp_standard",
                    schema_confirmed=True,
                    record_count=1,
                    accepted_count=1,
                    rejected_count=0,
                    duplicate_count=0,
                    status="completed",
                    created_by="usr-sup-p15",
                )
            )
            sess.add(
                Indicator(
                    id=ind_id,
                    indicator_type="url",
                    canonical_value=url,
                    registry_status="previously_reported",
                    blacklist_status="reported",
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            await sess.flush()
            comp = Complaint(
                id=uuid4(),
                batch_id=batch_id,
                external_ref=comp_ref,
                ncrp_id=comp_ref,
                unit="cyber-chennai",
                district="chennai",
            )
            sess.add(comp)
            await sess.flush()
            sess.add(Mention(complaint_id=comp.id, indicator_id=ind_id, mention_role="suspect"))
            sess.add(
                Observation(
                    observed_at=cap_ts,
                    indicator_id=ind_id,
                    source="mock_domain",
                    observation_type="domain_intel",
                    payload={"registrar": "BigRock Solutions Pvt Ltd", "domain_age_days": 30},
                )
            )
            sess.add(
                Capture(
                    id=cap_id,
                    indicator_id=ind_id,
                    job_id=job_id,
                    target_url=url,
                    final_url=url,
                    http_status=200,
                    captured_at=cap_ts,
                )
            )
            await sess.flush()
            sess.add_all(
                [
                    Artifact(
                        id=uuid4(),
                        capture_id=cap_id,
                        artifact_type="screenshot_desktop",
                        sha256=shot.sha256,
                        size_bytes=shot.size_bytes,
                        storage_uri=shot.storage_uri,
                        quarantine_status="clean",
                    ),
                    Artifact(
                        id=uuid4(),
                        capture_id=cap_id,
                        artifact_type="manifest",
                        sha256=m_stored.sha256,
                        size_bytes=m_stored.size_bytes,
                        storage_uri=m_stored.storage_uri,
                        quarantine_status="clean",
                    ),
                ]
            )
            sess.add(
                Assessment(
                    id=ass_id,
                    indicator_id=ind_id,
                    capture_id=cap_id,
                    fraud_category="investment_trading_scam",
                    risk_score=60.0,
                    verification_status="pending",
                    unit="cyber-chennai",
                    district="chennai",
                    ruleset_version="tn-ccw-default-v1",
                    rationale={
                        "final_level": "high",
                        "recommended_action": "notice",
                        "input_snapshot": {
                            "payment": {
                                "info_found": True,
                                "modes": ["upi_qr"],
                                "vpas": ["p15@ybl"],
                                "anonymous_transfer": True,
                                "personal_bank_account": True,
                            },
                            "domain": {"ips": ["198.51.100.88"], "domain_age_days": 30},
                        },
                        "payment": {"percentage": 60.0},
                        "overall": {
                            "percentage": 60.0,
                            "applicable_count": 2,
                            "flags": [
                                {
                                    "id": "P01",
                                    "group": "payment",
                                    "applicable": True,
                                    "triggered": True,
                                    "weight": 3,
                                },
                                {
                                    "id": "P02",
                                    "group": "payment",
                                    "applicable": True,
                                    "triggered": False,
                                    "weight": 2,
                                },
                            ],
                        },
                    },
                )
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 6.8.11: unauthorized user cannot finalize verification
            unauth_v = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_id),
                    "decision": "confirmed",
                    "remarks": "Should fail",
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert unauth_v.status_code == 403

            # Reject arbitrary supporting_evidence_ids not bound to capture (P0.4)
            bad_ev = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_id),
                    "decision": "confirmed",
                    "supporting_evidence_ids": ["fake-evidence-999"],
                    "remarks": "Bad evidence ref",
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert bad_ev.status_code == 422

            # Exercise RV-01 states: requires_further_examination, rejected, benign, confirmed
            for dec in ("requires_further_examination", "rejected", "benign_false_positive"):
                rv = await client.post(
                    "/v1/verifications",
                    json={
                        "assessment_id": str(ass_id),
                        "decision": dec,
                        "remarks": f"Checked {dec}",
                    },
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
                assert rv.status_code == 200, rv.text

            # 6.8.3/6.8.4/6.8.7/6.8.8/6.8.9: modify category, remarks, valid evidence & flags
            v_ok = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_id),
                    "decision": "confirmed",
                    "final_category": "job_recruitment_scam",
                    "confirmed_flags": ["P01"],
                    "rejected_flags": ["P02"],
                    "supporting_evidence_ids": [shot_sha],
                    "remarks": "Synthetic evidence reviewed",
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert v_ok.status_code == 200, v_ok.text

            rec = (
                await client.get(
                    f"/v1/indicators/{ind_id}",
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
            ).json()
            assert rec["human_verification_status"] == "confirmed"
            assert rec["fraud_type_verified"] == "job_recruitment_scam"
            assert rec["reviewer_remarks"] == "Synthetic evidence reviewed"
            assert rec["raw_red_flag_percentage"] is not None
            assert rec["captured_at"] == "2027-01-01T10:00:00Z"

            # 6.8.10: verification history persists all 4 decisions with actor + timestamp
            async with sessions() as hist_s:
                hist_count = int(
                    await hist_s.scalar(
                        text("SELECT count(*) FROM verification WHERE assessment_id = :aid"),
                        {"aid": ass_id},
                    )
                    or 0
                )
            assert hist_count == 4
            replay = await client.get(
                f"/v1/assessments/{ass_id}/explain",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert replay.status_code == 200
            history = replay.json()["review_history"]
            assert len(history) == len({row["verification_id"] for row in history}) == 4
            assert all(row["snapshot"] and row["verified_at"] for row in history)
            assert history[0]["decision"] == "confirmed"
            latest = history[0]["snapshot"]
            assert latest["confirmed_flags"] == ["P01"]
            assert latest["rejected_flags"] == ["P02"]
            assert latest["supporting_evidence_ids"] == [shot_sha]

            # Bilingual notice draft (EN + TA + BSA 2023)
            ta_facts = "தமிழ்நாடு சைபர் குற்றப் பிரிவு — உறுதிசெய்யப்பட்ட மோசடி."
            draft_resp = await client.post(
                f"/v1/actions/{ind_id}/notice",
                json={
                    "language": "both",
                    "addressee_kind": "registrar",
                    "justification_facts": ta_facts,
                    "include_bsa_certificate": True,
                },
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert draft_resp.status_code == 201, draft_resp.text
            draft = draft_resp.json()
            assert draft["status"] == "draft"
            docs_by_fmt = {d["format"]: d for d in draft["documents"]}
            assert set(docs_by_fmt.keys()) == {
                "docx_en",
                "pdf_en",
                "docx_ta",
                "pdf_ta",
                "bsa2023_docx",
                "annex_json",
            }
            if shutil.which("soffice") or shutil.which("libreoffice"):
                assert docs_by_fmt["pdf_en"]["pdf_engine"] == "libreoffice"
                assert docs_by_fmt["pdf_ta"]["pdf_engine"] == "libreoffice"

            # Independently parse DOCX (python-docx) and PDF (pypdf)
            for lang, expected_marker in (("en", "DRAFT"), ("ta", "வரைவு")):
                docx_raw = (
                    await client.get(
                        f"/v1/documents/{docs_by_fmt[f'docx_{lang}']['document_id']}",
                        headers={"Authorization": f"Bearer {analyst_tok}"},
                    )
                ).content
                parsed_docx = DocxDocument(io.BytesIO(docx_raw))
                docx_text = "\n".join(p.text for p in parsed_docx.paragraphs)
                assert expected_marker in docx_text
                assert "DRAFT" in docx_text
                assert comp_ref in docx_text
                assert url in docx_text
                assert shot_sha in docx_text
                assert ta_facts in docx_text

                pdf_raw = (
                    await client.get(
                        f"/v1/documents/{docs_by_fmt[f'pdf_{lang}']['document_id']}",
                        headers={"Authorization": f"Bearer {analyst_tok}"},
                    )
                ).content
                assert pdf_raw.startswith(b"%PDF")
                reader = PdfReader(io.BytesIO(pdf_raw))
                assert len(reader.pages) >= 1
                pdf_text = "\n".join(pg.extract_text() or "" for pg in reader.pages)
                assert "DRAFT" in pdf_text
                assert comp_ref in pdf_text
                assert shot_sha[:16] in pdf_text
                if lang == "ta":
                    # Confirm non-ASCII Tamil glyphs were preserved in searchable LibreOffice PDF
                    assert any("\u0b80" <= ch <= "\u0bff" for ch in pdf_text)

            # Four-eyes approval: verifier denied (403), stale auth denied (403), fresh succeeds
            action_id = draft["action_id"]
            approve_body = {
                "version": draft["version"],
                "final_remarks": "Verified against signed capture and hashes.",
            }
            assert (
                await client.post(
                    f"/v1/actions/{action_id}/approve",
                    json=approve_body,
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/v1/actions/{action_id}/approve",
                    json=approve_body,
                    headers={"Authorization": f"Bearer {legal_stale_tok}"},
                )
            ).status_code == 403
            ok_app = await client.post(
                f"/v1/actions/{action_id}/approve",
                json=approve_body,
                headers={"Authorization": f"Bearer {legal_fresh_tok}"},
            )
            assert ok_app.status_code == 200, ok_app.text
            assert ok_app.json()["status"] == "final"
            assert ok_app.json()["approved_by"] == "usr-leg-p15"
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            row = await cleanup.get(Indicator, ind_id)
            if row is not None:
                await cleanup.delete(row)
            await cleanup.execute(
                text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": batch_id}
            )
            b_row = await cleanup.get(IngestBatch, batch_id)
            if b_row is not None:
                await cleanup.delete(b_row)
