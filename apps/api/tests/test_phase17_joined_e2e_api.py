"""Phase 17 joined production-API E2E-01 & E2E-02 (PostgreSQL + OPA + LibreOffice)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import smtplib
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import openpyxl
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from docx import Document as DocxDocument
from pypdf import PdfReader
from sqlalchemy import select, text
from trace_api.audit import AuditService
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import (
    Artifact,
    Assessment,
    Capture,
    Indicator,
    IngestBatch,
    Observation,
    get_app_sessionmaker,
    get_audit_sessionmaker,
)
from trace_api.main import app
from trace_worker_core.monitoring.diff import MonitorSnapshot, compute_monitor_diff

from trace_domain import CollectResult
from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest
from trace_scoring import RiskScoringEngine, parse_ruleset_yaml

pytestmark = pytest.mark.usefixtures("isolated_database")


async def check_output(client: httpx.AsyncClient, token: str, iid: UUID, state: str) -> None:
    expected = json.loads(Path(__file__).with_name("out01.json").read_text())[state]
    headers = {"Authorization": f"Bearer {token}"}
    response = await client.get(f"/v1/indicators/{iid}", headers=headers)
    response.raise_for_status()
    body = response.json()
    assert {key: body[key] for key in expected} == expected
    async with get_app_sessionmaker()() as db:
        row = (
            await db.execute(
                text("""
            SELECT m.input_url, c.final_url, c.captured_at, a.risk_score,
                   a.verification_status, a.rationale, i.blacklist_status, v.notes,
                   coalesce(nullif(co.ncrp_id, ''), co.external_ref) AS ref, c.id AS bound
            FROM mention m JOIN indicator i ON m.indicator_id=i.id
            JOIN assessment a ON a.indicator_id=i.id JOIN capture c ON c.id=a.capture_id
            JOIN complaint co ON co.id=m.complaint_id
            LEFT JOIN verification v ON v.assessment_id=a.id
            WHERE i.id=:iid AND NOT m.is_victim_pii
        """),
                {"iid": iid},
            )
        ).one()
        assert [row.ref] == expected["complaint_ids"]
        assert (row.notes or "") == expected["reviewer_remarks"]
        assert str(row.bound) == body["bound_capture_id"]
        assert (body["latest_capture_id"] != str(row.bound)) == (state == "stale")
        assert row.input_url == expected["url"]
        assert row.final_url == expected["final_url"]
        assert row.captured_at == FROZEN_TS
        assert row.verification_status == expected["human_verification_status"]
        assert row.blacklist_status == expected["blacklist_status"]
        if state != "unavailable":
            assert row.risk_score == 60
            classification = row.rationale["classification"]
            assert classification["confidence"] == expected["ai_confidence"]
            assert classification["website_type"] == expected["website_type_ai"]
            assert classification["fraud_type"] == expected["fraud_type_ai"]
            payment = row.rationale["input_snapshot"]["payment"]
            assert payment["modes"] == expected["payment_modes"]
            assert payment["anonymous_transfer"] is False
            assert payment["gateways"] == []
            assert row.rationale["final_level"] == expected["risk_level"]
            observations = (
                await db.scalars(select(Observation).where(Observation.indicator_id == iid))
            ).all()
            assert any(o.source == expected["blacklist_source"] for o in observations)
            assert any(
                o.payload.get("hosting_provider") == expected["hosting_provider"]
                and o.payload.get("ips") == expected["hosting_ips"]
                and o.payload.get("domain_age_days") == 30
                for o in observations
            )
    for fmt in ("csv", "xlsx"):
        result = await client.get(f"/v1/exports?format={fmt}", headers=headers)
        result.raise_for_status()
        if fmt == "csv":
            rows = list(csv.DictReader(io.StringIO(result.text)))
        else:
            sheet = openpyxl.load_workbook(io.BytesIO(result.content)).active
            columns, *data = sheet.values
            rows = [dict(zip(columns, values, strict=True)) for values in data]
        record = next(r for r in rows if r["indicator_id"] == str(iid))
        for key, value in expected.items():
            cell = (
                ",".join(value) if isinstance(value, list) else "" if value is None else str(value)
            )
            assert (record[key] or "") == cell, (state, fmt, key)


ORACLE_YAML = """
ruleset: syn001-oracle-v1
version: "2027.01.01-oracle"
rules:
  - id: P01
    group: payment
    title: Anonymous fund transfer mechanism
    applicable: "payment.info_found == true"
    condition: "payment.anonymous_transfer == true"
    weight: 2
    explain: "Anonymous transfer enabled"
  - id: P02
    group: payment
    title: Payment directed to personal bank account
    applicable: "payment.info_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 3
    explain: "Personal bank account"
"""

FROZEN_TS = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)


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
    unit: str,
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
        headers={"kid": "test-kid-p17"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("locale", ["en", "ta"])
async def test_e2e01_joined_api_en_ta_full_lifecycle(
    locale: str, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2E-01 (EN & TA): real CSV ingest -> C01-C24 -> blocked pending -> review -> LibreOffice."""
    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    monkeypatch.setenv("TRACE_FROZEN_CLOCK_UTC", "2027-01-01T10:00:00Z")
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path / f"worm-e2e01-{locale}"))
    monkeypatch.delenv("TRACE_ALLOW_FALLBACK_PDF", raising=False)

    ed_key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", ed_key.public_key().public_bytes_raw().hex()
    )

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    unit = f"cyber-e2e01-{locale}-{uuid4().hex[:6]}"
    anl_tok = _token(rsa_priv, user_id=f"usr-anl-{locale}", role="analyst", unit=unit)
    sup_tok = _token(rsa_priv, user_id=f"usr-sup-{locale}", role="supervisor", unit=unit)
    leg_tok = _token(rsa_priv, user_id=f"usr-leg-{locale}", role="legal_reviewer", unit=unit)
    aud_tok = _token(
        rsa_priv, user_id=f"usr-aud-{locale}", role="auditor", unit="hq", district="statewide"
    )

    comp_ref = "SYN-001" if locale == "en" else "SYN-001-TA"
    # Unique URL path per locale prevents cross-test Indicator canonical uniqueness collision
    target_url = "http://trace-fixture.test/job" + ("" if locale == "en" else "-ta")
    final_url = "http://trace-fixture.test/job-info" + ("" if locale == "en" else "-ta")
    submitted = target_url if locale == "en" else target_url.replace("trace-", "TRACE-")
    narrative = (
        f"Victim victim@demo paid via fake job site {submitted} to reported@demo"
        if locale == "en"
        else (
            f"பாதிக்கப்பட்டவர் victim@demo போலி வேலை தளம் {submitted} "
            "மூலம் reported@demo க்கு பணம் செலுத்தினார்"
        )
    )
    csv_bytes = (
        "Complaint ID,Crime Additional Information,Suspect Details,Complainant Mobile\n"
        f'{comp_ref},"{narrative}","{submitted}, reported@demo",+919999900011\n'
    ).encode()

    sessions = get_app_sessionmaker()
    batch_id: UUID | None = None
    ind_id: UUID | None = None
    try:
        async with sessions.begin() as pre_clean:
            await pre_clean.execute(
                text(
                    "DELETE FROM enclave_job WHERE operation_id IN "
                    "(SELECT id FROM workflow_operation WHERE indicator_id IN "
                    "(SELECT id FROM indicator WHERE canonical_value = :url))"
                ),
                {"url": target_url},
            )
            await pre_clean.execute(
                text(
                    "DELETE FROM workflow_operation WHERE indicator_id IN "
                    "(SELECT id FROM indicator WHERE canonical_value = :url)"
                ),
                {"url": target_url},
            )
            await pre_clean.execute(
                text("DELETE FROM indicator WHERE canonical_value = :url"),
                {"url": target_url},
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Step 1 & 2: real production ingest endpoint (no direct DB complaint/indicator seed!)
            up = await client.post(
                "/v1/ingest/batches",
                files={"file": (f"syn001_{locale}.csv", csv_bytes, "text/csv")},
                data={"confirm_schema": "true", "profile_id": "ncrp_standard"},
                headers={"Authorization": f"Bearer {anl_tok}"},
            )
            assert up.status_code == 200, up.text
            body = up.json()
            assert body["accepted_count"] == 1
            batch_id = UUID(body["batch_id"])

            # Verify victim@demo NEVER entered indicator table
            async with sessions() as sess:
                victim_hit = await sess.scalar(
                    select(Indicator.id).where(Indicator.canonical_value == "victim@demo")
                )
                assert victim_hit is None
                ind = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == target_url)
                    )
                ).scalar_one()
                ind_id = ind.id

            # Steps 4-7: signed WORM capture + domain/TI obs + oracle scoring
            store = WORMStore()
            shot = store.write_bytes(
                b"\x89PNG\r\n\x1a\nsyn001-e2e", namespace="evidence", ext="png"
            )
            dom_obj = store.write_bytes(
                b"<html><head><title>SYN-001 Job Offer Verification</title></head>"
                b"<body>Job fee Rs 500 via UPI oracle@okaxis</body></html>",
                namespace="evidence",
                ext="html",
            )
            cap_id = uuid4()
            job_id = uuid4()
            manifest = build_and_sign_manifest(
                capture_id=cap_id,
                job_id=job_id,
                target_url=target_url,
                final_url=final_url,
                artefacts=[
                    EvidenceArtifactEntry(
                        artifact_type="screenshot_desktop",
                        filename="desktop.png",
                        sha256=shot.sha256,
                        size_bytes=shot.size_bytes,
                        storage_key=shot.storage_key,
                    ),
                    EvidenceArtifactEntry(
                        artifact_type="dom_html",
                        filename="dom.html",
                        sha256=dom_obj.sha256,
                        size_bytes=dom_obj.size_bytes,
                        storage_key=dom_obj.storage_key,
                    ),
                ],
                private_key=ed_key,
                captured_at=FROZEN_TS,
            )
            m_stored = store.write_bytes(
                manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
            )
            collect_result = CollectResult(
                job_id=job_id,
                url=target_url,  # type: ignore[arg-type]
                success=True,
                http_status=200,
                final_url=final_url,
                title="SYN-001 Job Offer Verification",
                redirect_chain=[
                    {"url": target_url, "status": 302},
                    {"url": final_url, "status": 200},
                ],
                manifest_uri=m_stored.storage_key,
                manifest_sha256=m_stored.sha256,
                artefacts=[a.model_dump(mode="json") for a in manifest.artefacts],
                completed_at=FROZEN_TS,
            )
            engine = RiskScoringEngine(parse_ruleset_yaml(ORACLE_YAML))
            scored = engine.score(
                {
                    "payment": {
                        "info_found": True,
                        "modes": ["upi"],
                        "vpas": ["oracle@okaxis"],
                        "gateways": [],
                        "anonymous_transfer": False,
                        "personal_bank_account": True,
                    }
                },
                reference_time=FROZEN_TS,
            )
            assert scored.overall.percentage == 60.0
            assert scored.final_level.value == "high"

            ass_id = uuid4()
            async with sessions.begin() as sess:
                ind_row = await sess.get(Indicator, ind_id)
                assert ind_row is not None
                ind_row.blacklist_status = "not_found"
                sess.add(
                    Capture(
                        id=cap_id,
                        indicator_id=ind_id,
                        job_id=job_id,
                        target_url=target_url,
                        final_url=final_url,
                        http_status=200,
                        redirect_chain=[
                            {"url": target_url, "status": 302},
                            {"url": final_url, "status": 200},
                        ],
                        captured_at=FROZEN_TS,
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
                            storage_uri=shot.storage_key,
                            quarantine_status="clean",
                        ),
                        Artifact(
                            id=uuid4(),
                            capture_id=cap_id,
                            artifact_type="dom_html",
                            sha256=dom_obj.sha256,
                            size_bytes=dom_obj.size_bytes,
                            storage_uri=dom_obj.storage_key,
                            quarantine_status="clean",
                        ),
                        Artifact(
                            id=uuid4(),
                            capture_id=cap_id,
                            artifact_type="manifest",
                            sha256=m_stored.sha256,
                            size_bytes=m_stored.size_bytes,
                            storage_uri=m_stored.storage_key,
                            quarantine_status="clean",
                        ),
                        Observation(
                            observed_at=FROZEN_TS,
                            indicator_id=ind_id,
                            source="Fixture domain feed",
                            observation_type="domain_intel",
                            payload={
                                "created_at": "2026-12-02T10:00:00Z",
                                "domain_age_days": 30,
                                "hosting_provider": "Fixture Host",
                                "ips": ["192.0.2.10"],
                                "registrar": "Fixture Registrar",
                                "registrar_abuse_email": "abuse@fixture-registrar.test",
                            },
                        ),
                        Observation(
                            observed_at=FROZEN_TS,
                            indicator_id=ind_id,
                            source="Fixture intelligence feed",
                            observation_type="blacklist",
                            payload={
                                "blacklist_state": "not_found",
                                "source": "Fixture intelligence feed",
                                "matched": False,
                            },
                        ),
                        Assessment(
                            id=ass_id,
                            indicator_id=ind_id,
                            capture_id=cap_id,
                            fraud_category="job_recruitment_scam",
                            risk_score=scored.overall.percentage,
                            verification_status="pending",
                            ruleset_version=scored.ruleset_version,
                            unit=unit,
                            district="chennai",
                            created_at=FROZEN_TS,
                            rationale={
                                "final_level": "high",
                                "recommended_action": "verify",
                                "classification": {
                                    "website_type": "job_portal",
                                    "fraud_type": "job_recruitment_scam",
                                    "confidence": 0.80,
                                    "mode": "mock_fixture",
                                },
                                "input_snapshot": scored.input_snapshot,
                                "payment": scored.payment.model_dump(mode="json"),
                                "overall": scored.overall.model_dump(mode="json"),
                            },
                        ),
                    ]
                )
                op_id = await sess.scalar(
                    text(
                        "SELECT id FROM workflow_operation "
                        "WHERE indicator_id = :iid AND monitor_id IS NULL "
                        "ORDER BY created_at DESC LIMIT 1"
                    ),
                    {"iid": ind_id},
                )
                await sess.execute(
                    text(
                        "UPDATE workflow_operation "
                        "SET state = 'review', capture_id = :cid, assessment_id = :aid "
                        "WHERE id = :oid"
                    ),
                    {"cid": cap_id, "aid": ass_id, "oid": op_id},
                )
                await sess.execute(
                    text(
                        "INSERT INTO enclave_job "
                        "(job_id, operation_id, subject, request, result, signer, received_at) "
                        "VALUES (:jid, :oid, 'collect.result', CAST(:req AS jsonb), "
                        "CAST(:res AS jsonb), :signer, :ts)"
                    ),
                    {
                        "jid": job_id,
                        "oid": op_id,
                        "req": json.dumps({"job_id": str(job_id), "url": target_url}),
                        "res": collect_result.model_dump_json(),
                        "signer": ed_key.public_key().public_bytes_raw().hex(),
                        "ts": FROZEN_TS,
                    },
                )

            # Step 8: warm 1 call, measure steady-state p95 over 10 reads and log verbatim
            r_rec = await client.get(
                f"/v1/indicators/{ind_id}",
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_rec.status_code == 200
            latencies_ms: list[float] = []
            for _ in range(10):
                t0 = time.perf_counter()
                rr = await client.get(
                    f"/v1/indicators/{ind_id}",
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
                latencies_ms.append((time.perf_counter() - t0) * 1000)
                assert rr.status_code == 200
            latencies_ms.sort()
            p95_ms = latencies_ms[8]
            print(f"E2E01_READ_P95_MS[{locale}]={p95_ms:.1f}")
            rec = r_rec.json()
            assert rec["final_url"] == final_url
            assert rec["complaint_ids"] == [comp_ref]
            assert rec["url"] == submitted
            assert rec["canonical_value"] == target_url
            assert rec["domain"] == "trace-fixture.test"
            assert rec["website_type_ai"] == "job_portal"
            assert rec["fraud_type_ai"] == "job_recruitment_scam"
            assert rec["hosting_ips"] == ["192.0.2.10"]
            assert rec["payment_modes"] == ["upi"]
            assert rec["anonymous_transfer"] is False
            assert rec["suspicious_payment_indicator"] == "Yes"
            assert rec["payment_red_flags"] == ["P02"]
            assert rec["payment_red_flag_count"] == 1
            assert rec["website_red_flags"] == []
            assert rec["website_red_flag_count"] == 0
            assert rec["human_verification_status"] == "pending"
            assert rec["reviewer_remarks"] == ""
            assert rec["action_recommended"] == "verify"
            assert rec["domain_age_days"] == 30
            assert rec["hosting_provider"] == "Fixture Host"
            assert rec["blacklist_status"] == "not_found"
            assert rec["blacklist_source"] == "Fixture intelligence feed"
            assert rec["payment_gateway"] == "Not Identified"
            assert rec["red_flag_percentage"] == 60.0
            assert rec["raw_red_flag_percentage"] == 50.0
            assert rec["risk_level"] == "high"
            assert rec["ai_confidence"] == 0.80
            assert rec["evidence_available"] is True
            assert rec["captured_at"] == "2027-01-01T10:00:00Z"

            if locale == "en":
                await check_output(client, sup_tok, ind_id, "pending")
            # Step 9: Pending notice attempt blocked (0 artifacts!)
            async with sessions() as snap:
                acts_before = int(await snap.scalar(text("SELECT count(*) FROM action")) or 0)
                docs_before = int(await snap.scalar(text("SELECT count(*) FROM document")) or 0)
            blk = await client.post(
                f"/v1/actions/{ind_id}/notice",
                json={
                    "language": locale,
                    "addressee_kind": "registrar",
                    "justification_facts": "Pending check",
                },
                headers={"Authorization": f"Bearer {anl_tok}"},
            )
            assert blk.status_code == 409
            async with sessions() as snap:
                assert (
                    int(await snap.scalar(text("SELECT count(*) FROM action")) or 0) == acts_before
                )
                assert (
                    int(await snap.scalar(text("SELECT count(*) FROM document")) or 0)
                    == docs_before
                )

            # Steps 10 & 11: Human verification
            remarks = (
                "Synthetic evidence reviewed"
                if locale == "en"
                else "தமிழ்நாடு சைபர் குற்றப் பிரிவு — செயற்கை ஆதாரம் சரிபார்க்கப்பட்டது."
            )
            ver = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_id),
                    "decision": "confirmed",
                    "final_category": "job_recruitment_scam",
                    "supporting_evidence_ids": [shot.sha256],
                    "remarks": remarks,
                },
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert ver.status_code == 200, ver.text
            # Simulated Temporal human_verified signal completion (no worker-core running here)
            async with sessions.begin() as sess:
                await sess.execute(
                    text(
                        "UPDATE workflow_operation SET state = 'completed' "
                        "WHERE indicator_id = :iid AND assessment_id = :aid"
                    ),
                    {"iid": ind_id, "aid": ass_id},
                )

            if locale == "en":
                await check_output(client, sup_tok, ind_id, "confirmed")
            # Verify CSV & XLSX parity post-review
            r_csv = await client.get(
                "/v1/exports?format=csv", headers={"Authorization": f"Bearer {sup_tok}"}
            )
            r_xlsx = await client.get(
                "/v1/exports?format=xlsx", headers={"Authorization": f"Bearer {sup_tok}"}
            )
            assert r_csv.status_code == 200 and r_xlsx.status_code == 200
            csv_row = next(
                r
                for r in csv.DictReader(io.StringIO(r_csv.text))
                if r["indicator_id"] == str(ind_id)
            )
            wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
            ws = wb.active
            assert ws is not None
            xl_data = list(ws.iter_rows(values_only=True))
            xl_hdr = [str(c) for c in xl_data[0]]
            xl_row = next(
                {
                    k: ("" if v is None else str(v))
                    for k, v in dict(zip(xl_hdr, r, strict=True)).items()
                }
                for r in xl_data[1:]
                if str(dict(zip(xl_hdr, r, strict=True))["indicator_id"]) == str(ind_id)
            )
            assert csv_row["reviewer_remarks"] == xl_row["reviewer_remarks"] == remarks
            assert csv_row == xl_row
            assert csv_row["url"] == submitted
            assert csv_row["canonical_value"] == target_url
            assert csv_row["human_verification_status"] == "confirmed"
            assert csv_row["action_recommended"] == "notice"
            assert csv_row["captured_at"] == xl_row["captured_at"] == "2027-01-01T10:00:00Z"

            # Step 12: Draft EN/TA DOCX + real LibreOffice PDF & independent parse + four-eyes
            delivery_attempts = []

            def no_mail(*args: Any, **kwargs: Any) -> None:
                delivery_attempts.append("smtp")
                pytest.fail("Notice delivery attempted")

            monkeypatch.setattr(smtplib.SMTP, "connect", no_mail)
            facts = f"{remarks} [SYN-FACT-{locale}]"
            draft_resp = await client.post(
                f"/v1/actions/{ind_id}/notice",
                json={
                    "language": locale,
                    "addressee_kind": "registrar",
                    "justification_facts": facts,
                },
                headers={"Authorization": f"Bearer {anl_tok}"},
            )
            assert draft_resp.status_code == 201, draft_resp.text
            draft = draft_resp.json()
            docs = {d["format"]: d for d in draft["documents"]}
            assert draft["status"] == "draft"
            assert len(draft["documents"]) == 3
            assert set(docs) == {f"pdf_{locale}", f"docx_{locale}", "annex_json"}
            assert docs[f"pdf_{locale}"]["pdf_engine"] == "libreoffice"
            track = f"/v1/notices/{draft['action_id']}"
            endpoint = f"/v1/actions/{draft['action_id']}/approve"
            analyst = {"Authorization": f"Bearer {anl_tok}"}
            legal = {"Authorization": f"Bearer {leg_tok}"}
            assert (await client.get(track, headers=analyst)).json()["generated_by_me"]
            files = {}
            for fmt, item in docs.items():
                download = await client.get(f"/v1/documents/{item['document_id']}", headers=analyst)
                assert download.status_code == 200
                assert download.headers["cache-control"] == "no-store"
                assert hashlib.sha256(download.content).hexdigest() == item["sha256"]
                files[fmt] = download.content
            annex = json.loads(files["annex_json"])
            assert annex["version"] == draft["version"]
            assert annex["capture"]["capture_id"] == str(cap_id)
            assert annex["documents"] == [
                d for d in draft["documents"] if d["format"] != "annex_json"
            ]
            d_bytes = files[f"docx_{locale}"]
            d_txt = "\n".join(p.text for p in DocxDocument(io.BytesIO(d_bytes)).paragraphs)
            assert (
                "DRAFT" in d_txt and comp_ref in d_txt and shot.sha256 in d_txt and remarks in d_txt
            )
            if locale == "ta":
                assert "வரைவு" in d_txt
            assert target_url in d_txt and final_url in d_txt and facts in d_txt
            p_bytes = files[f"pdf_{locale}"]
            p_txt = "\n".join(
                pg.extract_text() or "" for pg in PdfReader(io.BytesIO(p_bytes)).pages
            )
            assert "DRAFT" in p_txt and comp_ref in p_txt and shot.sha256[:16] in p_txt
            if locale == "ta":
                assert any("\u0b80" <= ch <= "\u0bff" for ch in p_txt)

            compact = "".join(p_txt.split())
            for value in (target_url, final_url, shot.sha256, f"SYN-FACT-{locale}"):
                assert value in compact
            if locale == "en":
                assert remarks in p_txt

            # Four-eyes: self-approval denied (403), independent legal_reviewer approves (200)
            approve_body = {
                "version": draft["version"],
                "final_remarks": "Independent E2E approval",
            }
            for actor in ("sup", "anl"):
                same = _token(
                    rsa_priv, user_id=f"usr-{actor}-{locale}", role="legal_reviewer", unit=unit
                )
                denial = await client.post(
                    endpoint, json=approve_body, headers={"Authorization": f"Bearer {same}"}
                )
                assert denial.status_code == 403, denial.text
            # Simulate a corrupted read without writing to immutable evidence.
            with monkeypatch.context() as fault:
                read = Path.read_bytes

                def damaged(path: Path) -> bytes:
                    data = read(path)
                    return data + b"!" if data == p_bytes else data

                fault.setattr(Path, "read_bytes", damaged)
                pdf_id = docs[f"pdf_{locale}"]["document_id"]
                assert (
                    await client.get(f"/v1/documents/{pdf_id}", headers=legal)
                ).status_code == 409
                denied = await client.post(endpoint, json=approve_body, headers=legal)
                assert denied.status_code == 409 and "integrity" in denied.text.lower()
            before = (await client.get(track, headers=legal)).json()
            assert before["status"] == "draft" and not before["approved_by"]
            assert not before["generated_by_me"]
            decision = await client.post(endpoint, json=approve_body, headers=legal)
            assert decision.status_code == 200, decision.text
            assert decision.json()["documents"] == draft["documents"]
            assert decision.json()["approved_by"] == f"usr-leg-{locale}"
            assert decision.json()["status"] == "final"
            assert (
                await client.post(endpoint, json=approve_body, headers=legal)
            ).status_code == 409
            assert not delivery_attempts

            # Steps 13-15: Monitoring diff check on payment rotation
            s0 = MonitorSnapshot(
                indicator_id=str(ind_id),
                domain="trace-fixture.test",
                captured_at=FROZEN_TS,
                payment_ids=["oracle@okaxis"],
            )
            s1 = MonitorSnapshot(
                indicator_id=str(ind_id),
                domain="trace-fixture.test",
                captured_at=FROZEN_TS + timedelta(hours=6),
                payment_ids=["rotated@ybl"],
            )
            diff = compute_monitor_diff(s0, s1)
            assert diff.changed_dimensions == ("payment_identifiers",)
            assert compute_monitor_diff(s0, s0).changed_dimensions == ()

            if locale == "en":
                async with sessions.begin() as sess:
                    sess.add(
                        Capture(
                            id=uuid4(),
                            indicator_id=ind_id,
                            job_id=uuid4(),
                            target_url=target_url,
                            final_url=final_url,
                            http_status=200,
                            captured_at=FROZEN_TS + timedelta(hours=6),
                        )
                    )
                await check_output(client, sup_tok, ind_id, "stale")
            # Step 16: Verify tamper-evident audit chain intact
            r_aud = await client.get(
                "/v1/audit?limit=5", headers={"Authorization": f"Bearer {aud_tok}"}
            )
            assert r_aud.status_code == 200
            r_chk = await client.get(
                "/v1/audit/verify-chain", headers={"Authorization": f"Bearer {aud_tok}"}
            )
            assert r_chk.status_code == 200 and r_chk.json()["valid"] is True
            async with get_audit_sessionmaker()() as aud_sess:
                chain = await AuditService.verify_chain(aud_sess)
                assert chain.valid is True
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            if ind_id is not None:
                await cleanup.execute(
                    text(
                        "DELETE FROM enclave_job WHERE operation_id IN "
                        "(SELECT id FROM workflow_operation WHERE indicator_id = :iid)"
                    ),
                    {"iid": ind_id},
                )
                await cleanup.execute(
                    text("DELETE FROM workflow_operation WHERE indicator_id = :iid"),
                    {"iid": ind_id},
                )
                row = await cleanup.get(Indicator, ind_id)
                if row is not None:
                    await cleanup.delete(row)
            if batch_id is not None:
                await cleanup.execute(
                    text(
                        "DELETE FROM enclave_job WHERE operation_id IN "
                        "(SELECT id FROM workflow_operation WHERE batch_id = :bid)"
                    ),
                    {"bid": batch_id},
                )
                await cleanup.execute(
                    text("DELETE FROM workflow_operation WHERE batch_id = :bid"), {"bid": batch_id}
                )
                await cleanup.execute(
                    text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": batch_id}
                )
                b = await cleanup.get(IngestBatch, batch_id)
                if b is not None:
                    await cleanup.delete(b)


@pytest.mark.asyncio
async def test_e2e02_joined_api_unavailable_blocked_notice(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2E-02: CSV ingest -> unavailable capture -> unknown score -> blocked notice -> audit."""
    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path / "worm-e2e02"))
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    unit = f"cyber-e2e02-{uuid4().hex[:6]}"
    anl_tok = _token(rsa_priv, user_id="usr-anl-e2e02", role="analyst", unit=unit)
    sup_tok = _token(rsa_priv, user_id="usr-sup-e2e02", role="supervisor", unit=unit)
    target_url = "http://trace-unavailable.test/down"
    csv_bytes = (
        "Complaint ID,Crime Additional Information,Suspect Details,Complainant Mobile\n"
        f'SYN-E2E02,"Victim could not reach {target_url}","{target_url}",+919999900022\n'
    ).encode()

    sessions = get_app_sessionmaker()
    batch_id: UUID | None = None
    ind_id: UUID | None = None
    try:
        async with sessions.begin() as pre_clean:
            await pre_clean.execute(
                text(
                    "DELETE FROM enclave_job WHERE operation_id IN "
                    "(SELECT id FROM workflow_operation WHERE indicator_id IN "
                    "(SELECT id FROM indicator WHERE canonical_value = :url))"
                ),
                {"url": target_url},
            )
            await pre_clean.execute(
                text(
                    "DELETE FROM workflow_operation WHERE indicator_id IN "
                    "(SELECT id FROM indicator WHERE canonical_value = :url)"
                ),
                {"url": target_url},
            )
            await pre_clean.execute(
                text("DELETE FROM indicator WHERE canonical_value = :url"),
                {"url": target_url},
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            up = await client.post(
                "/v1/ingest/batches",
                files={"file": ("e2e02.csv", csv_bytes, "text/csv")},
                data={"confirm_schema": "true", "profile_id": "ncrp_standard"},
                headers={"Authorization": f"Bearer {anl_tok}"},
            )
            assert up.status_code == 200, up.text
            batch_id = UUID(up.json()["batch_id"])
            async with sessions.begin() as sess:
                ind = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == target_url)
                    )
                ).scalar_one()
                ind_id = ind.id
                cap_id = uuid4()
                sess.add(
                    Capture(
                        id=cap_id,
                        indicator_id=ind_id,
                        job_id=uuid4(),
                        target_url=target_url,
                        final_url=None,
                        http_status=None,
                        failure_code="F01_UNAVAILABLE",
                        captured_at=FROZEN_TS,
                    )
                )
                await sess.flush()
                sess.add(
                    Assessment(
                        id=uuid4(),
                        indicator_id=ind_id,
                        capture_id=cap_id,
                        fraud_category="other_cyber_fraud",
                        risk_score=0.0,
                        verification_status="pending",
                        unit=unit,
                        district="chennai",
                        rationale={
                            "final_level": "unknown",
                            "status": "insufficient_evidence",
                            "recommended_action": "verify",
                            "payment": {"insufficient_evidence": True, "applicable_weight_sum": 0},
                            "overall": {"insufficient_evidence": True, "applicable_weight_sum": 0},
                        },
                    )
                )

            rec = (
                await client.get(
                    f"/v1/indicators/{ind_id}",
                    headers={"Authorization": f"Bearer {sup_tok}"},
                )
            ).json()
            assert rec["evidence_available"] is False
            assert rec["risk_level"] == "unknown"
            assert rec["red_flag_percentage"] is None
            assert rec["suspicious_payment_indicator"] == "Unknown"
            assert rec["human_verification_status"] == "pending"
            assert rec["failure_code"] == "F01_UNAVAILABLE"
            await check_output(client, sup_tok, ind_id, "unavailable")

            async with sessions() as snap:
                acts_before = int(await snap.scalar(text("SELECT count(*) FROM action")) or 0)
                docs_before = int(await snap.scalar(text("SELECT count(*) FROM document")) or 0)
            blk = await client.post(
                f"/v1/actions/{ind_id}/notice",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": "Attempt",
                },
                headers={"Authorization": f"Bearer {anl_tok}"},
            )
            assert blk.status_code == 409
            async with sessions() as snap:
                assert (
                    int(await snap.scalar(text("SELECT count(*) FROM action")) or 0) == acts_before
                )
                assert (
                    int(await snap.scalar(text("SELECT count(*) FROM document")) or 0)
                    == docs_before
                )

            async with get_audit_sessionmaker()() as aud_sess:
                chain = await AuditService.verify_chain(aud_sess)
                assert chain.valid is True
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            if ind_id is not None:
                await cleanup.execute(
                    text(
                        "DELETE FROM enclave_job WHERE operation_id IN "
                        "(SELECT id FROM workflow_operation WHERE indicator_id = :iid)"
                    ),
                    {"iid": ind_id},
                )
                await cleanup.execute(
                    text("DELETE FROM workflow_operation WHERE indicator_id = :iid"),
                    {"iid": ind_id},
                )
                row = await cleanup.get(Indicator, ind_id)
                if row is not None:
                    await cleanup.delete(row)
            if batch_id is not None:
                await cleanup.execute(
                    text(
                        "DELETE FROM enclave_job WHERE operation_id IN "
                        "(SELECT id FROM workflow_operation WHERE batch_id = :bid)"
                    ),
                    {"bid": batch_id},
                )
                await cleanup.execute(
                    text("DELETE FROM workflow_operation WHERE batch_id = :bid"), {"bid": batch_id}
                )
                await cleanup.execute(
                    text("DELETE FROM complaint WHERE batch_id = :bid"), {"bid": batch_id}
                )
                b = await cleanup.get(IngestBatch, batch_id)
                if b is not None:
                    await cleanup.delete(b)
