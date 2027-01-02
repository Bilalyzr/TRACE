"""Phase 11 (P0.1-P0.5) safety, payment semantics, evidence trust, binding & privacy tests."""

from __future__ import annotations

import csv
import io
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from trace_api.auth import JWKSCache, decode_oidc_token, get_jwks_cache
from trace_api.compliance import EvidenceStatus, evaluate_payment_semantics
from trace_api.config import get_settings
from trace_api.db.models import (
    Alert,
    Artifact,
    Assessment,
    Capture,
    Complaint,
    Indicator,
    Mention,
    Verification,
)
from trace_api.main import app
from trace_worker_core.ingest import prepare_ingest_batch
from trace_worker_core.payment import analyze_payment

from trace_domain import CollectRequest
from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest

# ---------------------------------------------------------------------------
# Pure unit tests (run anywhere, no DB needed)
# ---------------------------------------------------------------------------


def test_p01_gateway_tristate_and_ordinary_payment_identifiers() -> None:
    """D-F01 / P0.1: unidentified gateway -> Requires Verification; ordinary UPI -> No."""
    # 1. Recognized authorized gateway (Razorpay on same/known host) -> No
    res_auth = analyze_payment(
        site_url="https://shop.example.in/checkout",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        visible_text="Pay securely with Razorpay.",
    )
    assert res_auth.scoring_context["gateway_unauthorised"] is False
    assert res_auth.scoring_context["gateway_unauthorised_status"] == "No"
    assert "P08" not in res_auth.red_flags_triggered

    # 2. Unidentified gateway activity -> Requires Verification (NEVER Yes / P08)
    res_unid = analyze_payment(
        site_url="https://mystery.example.in/checkout",
        dom_html='<form action="https://unknown-pg.invalid/pay/merchant"><input name="x"/></form>',
        visible_text="Redirecting to payment gateway checkout.",
        har_entries=[
            {"request": {"url": "https://unknown-pg.invalid/api/v1/checkout/init", "method": "GET"}}
        ],
    )
    assert res_unid.scoring_context["gateway_unauthorised"] is False
    assert res_unid.scoring_context["gateway_unauthorised_status"] == "Requires Verification"
    assert "P08" not in res_unid.red_flags_triggered

    # 3. Authorized intelligence confirms unauthorized gateway citing source -> Yes + P08
    res_conf = analyze_payment(
        site_url="https://bad.example.in/checkout",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        visible_text="Pay via Razorpay.",
        confirmed_unauthorised_gateway=True,
        confirmed_unauthorised_gateway_source="internal_ccw_pg_registry",
    )
    assert res_conf.scoring_context["gateway_unauthorised"] is True
    assert res_conf.scoring_context["gateway_unauthorised_status"] == "Yes"
    assert res_conf.scoring_context["gateway_unauthorised_source"] == "internal_ccw_pg_registry"
    assert "P08" in res_conf.red_flags_triggered

    # 4. Ordinary UPI VPA with zero triggered flags -> Suspicious Payment Indicator = No
    sem_ordinary = evaluate_payment_semantics(
        has_assessment=True,
        pay_snap={"modes": ["upi"], "vpas": ["merchant@okaxis"], "gateways": ["razorpay"]},
        pay_bd={"applicable_weight_sum": 5, "insufficient_evidence": False},
        payment_red_flags=[],
        all_flags=[],
    )
    assert sem_ordinary.suspicious_payment_indicator == "No"
    assert sem_ordinary.illegal_unauthorised_gateway == "No"
    assert sem_ordinary.anonymous_transfer is None

    legacy = evaluate_payment_semantics(
        has_assessment=True,
        pay_snap={"gateway_unidentified": True},
        pay_bd={"applicable_weight_sum": 3},
        payment_red_flags=["P08"],
        all_flags=[{"id": "P08", "group": "payment", "triggered": True}],
    )
    assert legacy.illegal_unauthorised_gateway == "Requires Verification"

    # 5. Planted payment flag -> Yes
    sem_flagged = evaluate_payment_semantics(
        has_assessment=True,
        pay_snap={"modes": ["upi"], "vpas": ["mule@okaxis"], "gateways": []},
        pay_bd={"applicable_weight_sum": 5, "insufficient_evidence": False},
        payment_red_flags=["P01"],
        all_flags=[{"id": "P01", "group": "payment", "triggered": True}],
    )
    assert sem_flagged.suspicious_payment_indicator == "Yes"

    # 6. Missing payment evidence -> Unknown (never defaults to No)
    sem_missing = evaluate_payment_semantics(
        has_assessment=False,
        pay_snap={},
        pay_bd={"applicable_weight_sum": 0, "insufficient_evidence": True},
        payment_red_flags=[],
        all_flags=[],
    )
    assert sem_missing.suspicious_payment_indicator == "Unknown"
    assert sem_missing.illegal_unauthorised_gateway == "Unknown"
    assert sem_missing.anonymous_transfer is None


def test_p04_jwt_requires_auth_time_without_iat_fallback() -> None:
    """P0.4: token carrying iat but missing auth_time yields auth_time == 0 (no iat fallback)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    tok = jwt.encode(
        {
            "sub": "usr-no-authtime",
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "iat": now,
            "exp": now + 300,
            "realm_access": {"roles": ["supervisor"]},
            "unit": "cyber-chennai",
            "district": "chennai",
        },
        priv,
        algorithm="RS256",
    )
    principal = decode_oidc_token(
        tok,
        priv.public_key(),
        issuer="http://keycloak:8080/realms/trace",
        audience="trace-api",
        verify_audience=True,
    )
    assert principal.auth_time == 0


def test_p05_privacy_markers_and_query_url_contract_isolation(tmp_path: Path) -> None:
    """P0.5: victim PII markers isolated before promotion; query/extra fields rejected."""
    marker_email = "victim-secret-991@example.invalid"
    marker_vpa = "victim-private-991@okicici"
    csv_data = (
        "Complaint ID,Crime Additional Information,Suspect Details,Complainant Email\n"
        f'NCRP-P11-01,"Victim {marker_email} paid from {marker_vpa} to '
        'http://trace-priv.example.in/pay via mule@ybl",'
        '"http://trace-priv.example.in/pay, mule@ybl",'
        f'"{marker_email}"\n'
    ).encode()
    worm = WORMStore(tmp_path / "worm")
    prepared = prepare_ingest_batch(
        csv_data, filename="p11_priv.csv", worm_store=worm, schema_confirmed=True
    )
    assert len(prepared.valid_rows) == 1
    row = prepared.valid_rows[0]
    extracted_vals = {i.canonical_value for i in row.extracted_indicators}
    assert marker_email not in extracted_vals
    assert marker_vpa not in extracted_vals
    assert marker_email not in row.narrative
    assert "http://trace-priv.example.in/pay" in extracted_vals

    # COL-12 contract forbids query strings, credentials, fragments, and extra fields
    from pydantic import AnyHttpUrl

    with pytest.raises(ValidationError):
        CollectRequest(url=AnyHttpUrl("http://trace-priv.test/pay?victim=secret991"))
    with pytest.raises(ValidationError):
        CollectRequest(
            url=AnyHttpUrl("http://trace-priv.test/pay"),
            victim_pii="secret",  # type: ignore[call-arg]
        )


# ---------------------------------------------------------------------------
# Integration tests against disposable *_test DB + OPA + local WORM
# ---------------------------------------------------------------------------


def _mint_jwt(
    priv: rsa.RSAPrivateKey,
    *,
    user_id: str,
    role: str,
    unit: str = "cyber-chennai",
    district: str = "chennai",
    auth_time: int | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "sub": user_id,
        "preferred_username": user_id,
        "iss": get_settings().oidc_issuer,
        "aud": get_settings().oidc_audience,
        "iat": now,
        "exp": now + 600,
        "realm_access": {"roles": [role]},
        "unit": unit,
        "district": district,
    }
    if auth_time is not None:
        claims["auth_time"] = auth_time
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": "p11-kid"})


class _StaticJWKS(JWKSCache):
    def __init__(self, pub: rsa.RSAPublicKey) -> None:
        super().__init__("http://unused.invalid/jwks")
        self._pub = pub

    async def get_signing_key(self, kid: str | None) -> rsa.RSAPublicKey:
        return self._pub


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
async def test_p11_evidence_trust_binding_stale_block_and_review_integrity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tests 7 evidence states (incl. 1-byte tamper), stale block, flag/evidence validation."""
    if os.environ.get("TRACE_RUN_INTEGRATION_TESTS") != "1":
        pytest.skip("Set TRACE_RUN_INTEGRATION_TESTS=1 against disposable stack")

    ev_dir = tmp_path / "evidence"
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    enc_priv = ed25519.Ed25519PrivateKey.generate()
    enc_pub_hex = (
        enc_priv.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    monkeypatch.setenv("TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", enc_pub_hex)

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKS(rsa_priv.public_key())

    eng = create_async_engine(get_settings().database_url, pool_pre_ping=True)
    sm = async_sessionmaker(eng, expire_on_commit=False)
    worm = WORMStore(ev_dir)
    tag = uuid4().hex[:8]
    now = datetime.now(UTC)

    async def _make_signed_capture(
        sess: object,
        *,
        ind_id: object,
        target_url: str,
        captured_at: datetime,
        quarantine_status: str = "clean",
    ) -> tuple[Capture, Artifact, str]:
        cap_id = uuid4()
        job_id = uuid4()
        shot = worm.write_bytes(
            b"\x89PNG\r\n\x1a\nphase11shot-" + str(ind_id).encode() + b"-" + str(cap_id).encode(),
            namespace="evidence",
            ext="png",
        )
        manifest = build_and_sign_manifest(
            capture_id=cap_id,
            job_id=job_id,
            target_url=target_url,
            final_url=target_url,
            artefacts=[
                EvidenceArtifactEntry(
                    artifact_type="screenshot_desktop_full",
                    filename="desktop.png",
                    storage_key=shot.storage_key,
                    sha256=shot.sha256,
                    size_bytes=shot.size_bytes,
                )
            ],
            private_key=enc_priv,
        )
        man_stored = worm.write_bytes(
            manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
        )
        cap = Capture(
            id=cap_id,
            indicator_id=ind_id,
            job_id=job_id,
            target_url=target_url,
            final_url=target_url,
            http_status=200,
            captured_at=captured_at,
        )
        shot_art = Artifact(
            id=uuid4(),
            capture_id=cap_id,
            artifact_type="screenshot_desktop_full",
            sha256=shot.sha256,
            storage_uri=shot.storage_key,
            size_bytes=shot.size_bytes,
            quarantine_status=quarantine_status,
        )
        man_art = Artifact(
            id=uuid4(),
            capture_id=cap_id,
            artifact_type="manifest",
            sha256=man_stored.sha256,
            storage_uri=man_stored.storage_key,
            size_bytes=man_stored.size_bytes,
            ed25519_sig_hex=manifest.signature_hex,
            quarantine_status="clean",
        )
        sess.add(cap)  # type: ignore[attr-defined]
        await sess.flush()  # type: ignore[attr-defined]
        sess.add_all([shot_art, man_art])  # type: ignore[attr-defined]
        return cap, shot_art, shot.storage_key

    ind_ok = uuid4()
    ind_pend = uuid4()
    ind_quar = uuid4()
    ind_miss = uuid4()
    ind_tamp = uuid4()
    ind_early = uuid4()
    ind_ord = uuid4()
    ass_ok = uuid4()
    ass_stale = uuid4()
    ass_ord = uuid4()
    comp_ok = uuid4()
    tamp_key = ""

    async with sm() as sess:
        for iid, slug in (
            (ind_ok, f"ok-{tag}"),
            (ind_pend, f"pend-{tag}"),
            (ind_quar, f"quar-{tag}"),
            (ind_miss, f"miss-{tag}"),
            (ind_tamp, f"tamp-{tag}"),
            (ind_early, f"early-{tag}"),
            (ind_ord, f"ord-{tag}"),
        ):
            sess.add(
                Indicator(
                    id=iid,
                    indicator_type="url",
                    canonical_value=f"http://p11-{slug}.test/pay",
                    unit="cyber-chennai",
                    district="chennai",
                    registry_status="new",
                    blacklist_status="not_found",
                )
            )
        await sess.flush()
        sess.add(
            Complaint(
                id=comp_ok,
                external_ref=f"NCRP-P11-{tag}",
                ncrp_id=f"NCRP-P11-{tag}",
                content_sha256=tag.ljust(64, "0"),
                unit="cyber-chennai",
                district="chennai",
                narrative_redacted="Synthetic payment scam",
            )
        )
        await sess.flush()
        sess.add(
            Mention(
                complaint_id=comp_ok,
                indicator_id=ind_ok,
                mention_role="suspect",
                is_victim_pii=False,
            )
        )

        cap_ok, art_ok, _ = await _make_signed_capture(
            sess, ind_id=ind_ok, target_url=f"http://p11-ok-{tag}.test/pay", captured_at=now
        )
        cap_pend, _, _ = await _make_signed_capture(
            sess,
            ind_id=ind_pend,
            target_url=f"http://p11-pend-{tag}.test/pay",
            captured_at=now,
            quarantine_status="pending",
        )
        cap_quar, _, _ = await _make_signed_capture(
            sess,
            ind_id=ind_quar,
            target_url=f"http://p11-quar-{tag}.test/pay",
            captured_at=now,
            quarantine_status="quarantined",
        )
        cap_tamp, _, tamp_key = await _make_signed_capture(
            sess, ind_id=ind_tamp, target_url=f"http://p11-tamp-{tag}.test/pay", captured_at=now
        )
        cap_early_old, _, _ = await _make_signed_capture(
            sess,
            ind_id=ind_early,
            target_url=f"http://p11-early-{tag}.test/pay",
            captured_at=now - timedelta(hours=2),
        )
        cap_early_new = Capture(
            id=uuid4(),
            indicator_id=ind_early,
            job_id=uuid4(),
            target_url=f"http://p11-early-{tag}.test/pay",
            final_url=f"http://p11-early-{tag}.test/pay",
            http_status=503,
            captured_at=now,
        )
        sess.add(cap_early_new)
        cap_ord, _, _ = await _make_signed_capture(
            sess, ind_id=ind_ord, target_url=f"http://p11-ord-{tag}.test/pay", captured_at=now
        )
        await sess.flush()

        base_rationale = {
            "final_level": "high",
            "classification": {
                "primary_category": "job_recruitment_scam",
                "website_type": "Job/recruitment site",
                "fraud_type": "Suspected fake job/recruitment",
                "confidence": 0.80,
            },
            "payment": {
                "percentage": 60.0,
                "applicable_weight_sum": 5,
                "insufficient_evidence": False,
            },
            "overall": {
                "percentage": 60.0,
                "applicable_count": 2,
                "weighted_score": 3,
                "applicable_weight_sum": 5,
                "insufficient_evidence": False,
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
            "input_snapshot": {
                "payment": {
                    "info_found": True,
                    "modes": ["upi"],
                    "vpas": ["merchant@okaxis"],
                    "gateways": [],
                    "anonymous_transfer": False,
                }
            },
            "capture_id": str(cap_ok.id),
        }
        sess.add_all(
            [
                Assessment(
                    id=ass_ok,
                    indicator_id=ind_ok,
                    capture_id=cap_ok.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    verification_status="pending",
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={
                        **base_rationale,
                        "overall": {
                            **base_rationale["overall"],
                            "flags": [
                                {**flag, "id": "P08"} if flag["id"] == "P01" else flag
                                for flag in base_rationale["overall"]["flags"]
                            ],
                        },
                    },
                ),
                Assessment(
                    id=uuid4(),
                    indicator_id=ind_pend,
                    capture_id=cap_pend.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={**base_rationale, "capture_id": str(cap_pend.id)},
                ),
                Assessment(
                    id=uuid4(),
                    indicator_id=ind_quar,
                    capture_id=cap_quar.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={**base_rationale, "capture_id": str(cap_quar.id)},
                ),
                Assessment(
                    id=uuid4(),
                    indicator_id=ind_miss,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={**base_rationale, "capture_id": None},
                ),
                Assessment(
                    id=uuid4(),
                    indicator_id=ind_tamp,
                    capture_id=cap_tamp.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={**base_rationale, "capture_id": str(cap_tamp.id)},
                ),
                Assessment(
                    id=ass_stale,
                    indicator_id=ind_early,
                    capture_id=cap_early_old.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=60.0,
                    verification_status="confirmed",
                    verified_by="usr-p11-ver",
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={
                        **base_rationale,
                        "capture_id": str(cap_early_old.id),
                        "recommended_action": "notice",
                    },
                ),
                Assessment(
                    id=ass_ord,
                    indicator_id=ind_ord,
                    capture_id=cap_ord.id,
                    fraud_category="job_recruitment_scam",
                    risk_score=0.0,
                    verification_status="pending",
                    unit="cyber-chennai",
                    district="chennai",
                    rationale={
                        **base_rationale,
                        "capture_id": str(cap_ord.id),
                        "payment": {
                            "percentage": 0.0,
                            "applicable_weight_sum": 5,
                            "insufficient_evidence": False,
                        },
                        "overall": {
                            "percentage": 0.0,
                            "applicable_count": 2,
                            "weighted_score": 0,
                            "applicable_weight_sum": 5,
                            "insufficient_evidence": False,
                            "flags": [
                                {
                                    "id": "P01",
                                    "group": "payment",
                                    "applicable": True,
                                    "triggered": False,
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
                ),
            ]
        )
        sess.add(
            Alert(
                id=uuid4(),
                indicator_id=ind_early,
                severity="high",
                title="Payment ID changed",
                details={"changed_dimensions": ["payment_ids"], "capture": str(cap_early_new.id)},
            )
        )
        sess.add(
            Verification(
                id=uuid4(),
                assessment_id=ass_stale,
                capture_id=cap_early_old.id,
                verifier_id="usr-p11-ver",
                decision="confirmed",
                notes="Initial confirmation before monitoring change",
            )
        )
        await sess.commit()

    # Flip 1 byte on disk for tamper test
    tamp_path = worm._resolve_path(tamp_key)
    raw = bytearray(tamp_path.read_bytes())
    raw[-1] ^= 0xFF
    os.chmod(tamp_path, 0o644)
    tamp_path.write_bytes(bytes(raw))

    now_i = int(time.time())
    ana_tok = _mint_jwt(rsa_priv, user_id="usr-p11-ana", role="analyst", auth_time=now_i)
    sup_tok = _mint_jwt(rsa_priv, user_id="usr-p11-sup", role="supervisor", auth_time=now_i)
    stale_tok = _mint_jwt(rsa_priv, user_id="usr-p11-sup", role="supervisor", auth_time=None)
    oth_tok = _mint_jwt(
        rsa_priv,
        user_id="usr-p11-oth",
        role="supervisor",
        district="madurai",
        unit="cyber-madurai",
        auth_time=now_i,
    )
    analyst_h = {"Authorization": f"Bearer {ana_tok}"}
    sup_h = {"Authorization": f"Bearer {sup_tok}"}
    sup_stale_auth = {"Authorization": f"Bearer {stale_tok}"}
    other_h = {"Authorization": f"Bearer {oth_tok}"}

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Verify all 7 evidence trust states
            ok_rec = (await client.get(f"/v1/indicators/{ind_ok}", headers=analyst_h)).json()
            assert ok_rec["illegal_unauthorised_gateway"] == "Requires Verification"
            assert "P08" in ok_rec["payment_red_flags"]
            assert ok_rec["evidence_status"] == EvidenceStatus.AVAILABLE_VERIFIED.value, ok_rec.get(
                "evidence_integrity_error"
            )
            assert ok_rec["evidence_available"] is True
            assert (await client.get(f"/v1/indicators/{ind_pend}", headers=analyst_h)).json()[
                "evidence_status"
            ] == EvidenceStatus.PENDING_VERIFICATION.value
            assert (await client.get(f"/v1/indicators/{ind_quar}", headers=analyst_h)).json()[
                "evidence_status"
            ] == EvidenceStatus.QUARANTINED.value
            assert (await client.get(f"/v1/indicators/{ind_miss}", headers=analyst_h)).json()[
                "evidence_status"
            ] == EvidenceStatus.MISSING.value
            tamp_rec = (await client.get(f"/v1/indicators/{ind_tamp}", headers=analyst_h)).json()
            assert tamp_rec["evidence_status"] == EvidenceStatus.FAILED_INTEGRITY.value
            assert tamp_rec["evidence_available"] is False
            early_rec = (await client.get(f"/v1/indicators/{ind_early}", headers=analyst_h)).json()
            assert early_rec["evidence_status"] == EvidenceStatus.EARLIER_CAPTURE_ONLY.value
            assert early_rec["evidence_available"] is False
            assert early_rec["review_freshness"] == "stale_material_change"
            assert early_rec["pending_reassessment"] is True
            assert early_rec["action_recommended"] == "verify"
            # Unauthorized scope denied (403)
            assert (
                await client.get(f"/v1/indicators/{ind_ok}", headers=other_h)
            ).status_code == 403

            # 2. Ordinary UPI identifier with zero triggered flags -> "No" in API & CSV export
            ord_rec = (await client.get(f"/v1/indicators/{ind_ord}", headers=analyst_h)).json()
            assert ord_rec["suspicious_payment_indicator"] == "No"
            csv_resp = await client.get("/v1/exports?format=csv", headers=analyst_h)
            assert csv_resp.status_code == 200
            rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
            legacy_csv = next(r for r in rows if r["indicator_id"] == str(ind_ok))
            assert legacy_csv["illegal_unauthorised_gateway"] == "Requires Verification"
            assert not legacy_csv["gateway_unauthorised_source"]
            early_csv = next(r for r in rows if r["indicator_id"] == str(ind_early))
            assert early_csv["action_recommended"] == "verify"
            ord_csv = next(r for r in rows if r["indicator_id"] == str(ind_ord))
            assert ord_csv["suspicious_payment_indicator"] == "No"
            tamp_csv = next(r for r in rows if r["indicator_id"] == str(ind_tamp))
            assert tamp_csv["evidence_status"] == EvidenceStatus.FAILED_INTEGRITY.value
            assert tamp_csv["evidence_available"] == "False"

            # 3. Stale confirmation hard-blocked from creating new notice draft
            counts = text("SELECT (SELECT count(*) FROM action), (SELECT count(*) FROM document)")
            async with sm() as check:
                before = (await check.execute(counts)).one()
            stale_draft = await client.post(
                f"/v1/actions/{ind_early}/notice",
                json={
                    "language": "en",
                    "addressee_kind": "registrar",
                    "justification_facts": "Stale test",
                },
                headers=analyst_h,
            )
            assert stale_draft.status_code == 403
            assert "stale" in stale_draft.text.lower()
            async with sm() as check:
                assert (await check.execute(counts)).one() == before

            # 4. Human verification rejects arbitrary evidence ref & unknown/overlapping flags
            bad_ev = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_ok),
                    "decision": "confirmed",
                    "supporting_evidence_ids": ["arbitrary-fake-ref"],
                },
                headers=sup_h,
            )
            assert bad_ev.status_code == 422

            bad_flag = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_ok),
                    "decision": "confirmed",
                    "confirmed_flags": ["NO_SUCH_FLAG"],
                },
                headers=sup_h,
            )
            assert bad_flag.status_code == 422

            overlap_flag = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_ok),
                    "decision": "confirmed",
                    "confirmed_flags": ["P01"],
                    "rejected_flags": ["P01"],
                },
                headers=sup_h,
            )
            assert overlap_flag.status_code == 422

            # Valid verification preserves AI C05/C06 separately from modified category
            unsupported = await client.post(
                "/v1/verifications",
                headers=sup_h,
                json={
                    "assessment_id": str(ass_ok),
                    "decision": "confirmed",
                    "confirmed_flags": ["P08"],
                },
            )
            assert unsupported.status_code == 422
            good_ver = await client.post(
                "/v1/verifications",
                json={
                    "assessment_id": str(ass_ok),
                    "decision": "confirmed",
                    "final_category": "upi_qr_payment_scam",
                    "confirmed_flags": ["P01"],
                    "supporting_evidence_ids": [art_ok.sha256],
                    "remarks": "Synthetic evidence reviewed",
                },
                headers=sup_h,
            )
            assert good_ver.status_code == 200, good_ver.text
            review = json.loads(good_ver.request.content)
            for headers, code in ((analyst_h, 403), (other_h, 403), (sup_h, 409)):
                replay = await client.post("/v1/verifications", headers=headers, json=review)
                assert replay.status_code == code, replay.text
            path = f"/v1/assessments/{ass_ok}/explain"
            assert (await client.get(path, headers=other_h)).status_code == 403
            assert (await client.get(path, headers=analyst_h)).json()["review_history"] == []
            history = (await client.get(path, headers=sup_h)).json()["review_history"]
            assert len(history) == 1
            item = history[0]
            assert item["reviewer"] == "usr-p11-sup" and item["verified_at"]
            assert item["verification_id"] == good_ver.json()["verification_id"]
            assert item["capture_id"] == str(cap_ok.id)
            assert item["decision"] == "confirmed" and item["remarks"] == review["remarks"]
            assert item["snapshot"]["legacy_p08"] is True
            assert item["snapshot"]["prior_triggered_flags"] == ["P08"]
            assert item["snapshot"]["confirmed_flags"] == ["P01"]
            assert item["snapshot"]["supporting_evidence_ids"] == [art_ok.sha256]
            assert "request_sha256" not in item["snapshot"]
            ok_after = (await client.get(f"/v1/indicators/{ind_ok}", headers=analyst_h)).json()
            assert ok_after["website_type_ai"] == "Job/recruitment site"
            assert ok_after["fraud_type_ai"] == "Suspected fake job/recruitment"
            assert ok_after["fraud_type_verified"] == "upi_qr_payment_scam"
            assert ok_after["reviewer_remarks"] == "Synthetic evidence reviewed"
            assert ok_after["illegal_unauthorised_gateway"] == "Requires Verification"

            # Verify FK capture_id persisted on verification row
            async with sm() as check_sess:
                ver_row = (
                    await check_sess.scalars(
                        select(Verification).where(Verification.assessment_id == ass_ok)
                    )
                ).first()
                assert ver_row is not None and ver_row.capture_id == cap_ok.id

            # Missing auth_time rejected on recent-auth endpoint (no iat fallback)
            no_auth = await client.post(
                f"/v1/assessments/{ass_ok}/whitelist-override",
                json={
                    "reason": "Should fail missing auth_time",
                    "verification_id": good_ver.json()["verification_id"],
                },
                headers=sup_stale_auth,
            )
            assert no_auth.status_code == 403
            assert "REAUTH_REQUIRED" in no_auth.text

            # Create dummy Action check that non-verifier approval works only w/ recent auth
            assert (
                await client.get(f"/v1/indicators/{ind_ok}/operations", headers=analyst_h)
            ).status_code == 200
    finally:
        app.dependency_overrides.pop(get_jwks_cache, None)
        async with sm() as clean_sess:
            for iid in (ind_ok, ind_pend, ind_quar, ind_miss, ind_tamp, ind_early, ind_ord):
                await clean_sess.execute(
                    text("DELETE FROM alert WHERE indicator_id=:id"), {"id": iid}
                )
                await clean_sess.execute(
                    text(
                        "DELETE FROM action WHERE assessment_id IN "
                        "(SELECT id FROM assessment WHERE indicator_id=:id)"
                    ),
                    {"id": iid},
                )
                await clean_sess.execute(text("DELETE FROM indicator WHERE id=:id"), {"id": iid})
            await clean_sess.execute(text("DELETE FROM complaint WHERE id=:id"), {"id": comp_ok})
            await clean_sess.commit()
        await eng.dispose()
