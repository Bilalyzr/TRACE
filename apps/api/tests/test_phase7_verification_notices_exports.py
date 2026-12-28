"""Integration tests for Phase 7 Verification, Sec 79(3)(b) Notices, Exports & Config APIs."""

from __future__ import annotations

import asyncio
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
async def test_no02_blocked_notice_states_return_non_200() -> None:
    """NO-02: pending, rejected, benign, no-evidence, and unauthorized notice requests fail."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    analyst_tok = _token(key, user_id="usr-anl-no02", role="analyst", unit="cyber-chennai")
    unauth_tok = _token(key, user_id="usr-cfg-no02", role="config_admin", unit="cyber-chennai")

    sessions = get_app_sessionmaker()
    created_ids: list[Any] = []
    try:
        async with sessions.begin() as sess:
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
                sess.add(
                    Assessment(
                        indicator_id=iid,
                        fraud_category="job_offer_fraud",
                        risk_score=75.0,
                        verification_status=vstatus,
                        verified_by="usr-sup-no02" if vstatus == "confirmed" else None,
                        unit="cyber-chennai",
                        district="chennai",
                    )
                )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            for iid in created_ids:
                resp = await client.post(
                    f"/v1/actions/{iid}/notice",
                    json={"language": "en", "addressee_kind": "registrar"},
                    headers={"Authorization": f"Bearer {analyst_tok}"},
                )
                assert resp.status_code not in (200, 201)

            unauth_resp = await client.post(
                f"/v1/actions/{created_ids[-1]}/notice",
                json={"language": "en", "addressee_kind": "registrar"},
                headers={"Authorization": f"Bearer {unauth_tok}"},
            )
            assert unauth_resp.status_code == 403
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            for iid in created_ids:
                row = await cleanup.get(Indicator, iid)
                if row is not None:
                    await cleanup.delete(row)


@pytest.mark.asyncio
async def test_out01_section_c_24_fields_and_insufficient_evidence_states() -> None:
    """OUT-01 / RV-01: Section C record exposes 24 fields, unknown when unassessed, & CSV cols."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(key.public_key())
    sup_tok = _token(key, user_id="usr-sup-out01", role="supervisor", unit="cyber-chennai")

    sessions = get_app_sessionmaker()
    ids: dict[str, Any] = {}
    empty_iid = uuid4()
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
                "website_type_verified",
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

            # SYN-ORACLE oracle value assertions
            r_oracle = await client.get(
                f"/v1/indicators/{ids['syn_oracle_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_oracle.status_code == 200
            rec_oracle = r_oracle.json()
            assert rec_oracle["risk_level"] == "high"
            assert rec_oracle["red_flag_percentage"] == 60.0
            assert rec_oracle["website_type_ai"] == "job_portal"
            assert rec_oracle["fraud_type_ai"] == "job_fraud"
            assert rec_oracle["fraud_type_ai"] != rec_oracle["website_type_ai"]
            assert rec_oracle["blacklist_status"] == "not_found"
            assert rec_oracle["captured_at"] is not None
            assert isinstance(rec_oracle["domain_age_days"], int)

            # SYN-002 has insufficient evidence / failure capture
            r2 = await client.get(
                f"/v1/indicators/{ids['syn002_indicator_id']}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r2.status_code == 200
            rec2 = r2.json()
            assert rec2["risk_level"] == "unknown"
            assert rec2["red_flag_percentage"] is None
            assert rec2["failure_code"] == "page_unavailable"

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

            # Export CSV includes Section C columns and strips victim PII
            exp = await client.get(
                "/v1/exports?format=csv",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert exp.status_code == 200
            header_line = exp.text.splitlines()[0]
            for col in (
                "fraud_type_ai",
                "payment_gateway",
                "applicable_criteria_count",
                "reviewer_remarks",
            ):
                assert col in header_line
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
