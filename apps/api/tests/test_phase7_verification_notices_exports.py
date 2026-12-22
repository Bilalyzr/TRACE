"""Integration tests for Phase 7 Verification, Sec 79(3)(b) Notices, Exports & Config APIs."""

from __future__ import annotations

import asyncio
import io
import json
import time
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
from trace_api.db.models import Complaint, Mention
from trace_api.main import app
from trace_api.routes.evidence import capture_index

from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest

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
            assert r_recol.status_code == 202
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

            # Verify DOCX + EN & TA PDFs via LibreOffice + pypdf: Tamil script & no placeholders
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
