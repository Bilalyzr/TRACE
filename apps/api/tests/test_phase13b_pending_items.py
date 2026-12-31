"""Targeted acceptance tests for the 15 remaining items (6.4.8-6.4.11, 6.5.1-6.5.4, 6.7.9-15)."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import delete, select
from trace_api.auth import JWKSCache, get_jwks_cache
from trace_api.config import get_settings
from trace_api.db import get_app_sessionmaker
from trace_api.db.models import (
    Artifact,
    Assessment,
    Capture,
    ConfigVersion,
    Edge,
    Indicator,
    Observation,
    Verification,
)
from trace_api.main import app

from trace_evidence import WORMStore, verify_manifest_and_artefacts
from trace_graph import (
    EdgeStrength,
    EdgeType,
    IndicatorSignalBundle,
    extract_infrastructure_edges,
)
from trace_scoring import (
    ActionRecommendation,
    RiskLevel,
    RiskScoringEngine,
    load_ruleset,
    parse_ruleset_yaml,
)


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: rsa.RSAPublicKey) -> None:
        self._key = public_key

    async def get_signing_key(self, _kid: str | None) -> rsa.RSAPublicKey:
        return self._key


def _make_token(
    private_key: rsa.RSAPrivateKey | Any,
    *,
    user_id: str,
    role: str,
    unit: str = "cyber-chennai",
    district: str = "chennai",
) -> str:
    now = int(time.time())
    settings = get_settings()
    return jwt.encode(
        {
            "sub": user_id,
            "preferred_username": user_id,
            "iss": settings.oidc_issuer,
            "aud": settings.oidc_audience,
            "iat": now,
            "auth_time": now,
            "exp": now + 600,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": district,
            "amr": ["pwd", "otp"],
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "p13b-key"},
    )


_ORACLE_V1_YAML = """
ruleset: syn001-oracle-v1
version: "2027.01.01-oracle"
levels:
  low: 0
  medium: 25
  high: 50
  critical: 75
rules:
  - id: P01
    group: payment
    title: "Anonymous fund transfer mechanism"
    applicable: "payment.info_found == true"
    condition: "payment.anonymous_transfer == true"
    weight: 3
    explain: "Payment uses an anonymous transfer channel ({payment.modes})."
  - id: P02
    group: payment
    title: "Payment directed to a personal/individual bank account"
    applicable: "payment.bank_details_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 2
    explain: "Payment goes to a personal bank account."
"""

_ORACLE_V2_YAML = (
    _ORACLE_V1_YAML.replace("2027.01.01-oracle", "2027.02.01-oracle")
    .replace("weight: 3", "weight: 9")
    .replace("weight: 2", "weight: 1")
)


# ---------------------------------------------------------------------------
# 6.4.8 & 6.4.9 — GR-02 Edge Evidence & Commodity-Hosting Suppression
# ---------------------------------------------------------------------------


def test_gr02_all_13_edge_types_carry_evidence_and_commodity_suppressed() -> None:
    """6.4.8 & 6.4.9: every edge carries evidence; commodity CDN IP/NS suppressed; hist weak."""
    ev_a = str(uuid4())
    ev_b = str(uuid4())
    vec = [0.9, 0.1, 0.0, 0.2]
    b_a = IndicatorSignalBundle(
        indicator_id="a",
        canonical_value="https://alpha.invalid",
        ips=["198.51.100.10"],
        historical_ips=["203.0.113.20"],
        nameservers=["ns1.custom-cluster.invalid"],
        cert_fingerprints_or_sans=["fp:abc123"],
        registrant_pattern="reg-pattern-42",
        gateway_merchant_ids=["MERCH_42"],
        vpas=["alpha@okaxis"],
        redirect_targets=["beta.invalid"],
        page_references=["beta.invalid"],
        favicon_mmh3=424242,
        dom_simhash="ffffffffffffffff",
        screenshot_phash="aaaaaaaaaaaaaaaa",
        text_embedding=vec,
        evidence_ids=[ev_a],
    )
    b_b = IndicatorSignalBundle(
        indicator_id="b",
        canonical_value="https://beta.invalid",
        ips=["198.51.100.10"],
        historical_ips=["203.0.113.20"],
        nameservers=["ns1.custom-cluster.invalid"],
        cert_fingerprints_or_sans=["fp:abc123"],
        registrant_pattern="reg-pattern-42",
        gateway_merchant_ids=["MERCH_42"],
        vpas=["alpha@okaxis"],
        favicon_mmh3=424242,
        dom_simhash="ffffffffffffffff",
        screenshot_phash="aaaaaaaaaaaaaaaa",
        text_embedding=vec,
        evidence_ids=[ev_b],
    )
    # Unrelated domains sharing ONLY commodity CDN IP + commodity DNS providers
    c_1 = IndicatorSignalBundle(
        indicator_id="c1",
        canonical_value="https://shop1.invalid",
        ips=["104.16.10.5"],
        historical_ips=["104.16.10.5"],
        nameservers=["ada.ns.cloudflare.com", "ns01.domaincontrol.com"],
        cdn_providers=["cloudflare"],
        evidence_ids=[str(uuid4())],
    )
    c_2 = IndicatorSignalBundle(
        indicator_id="c2",
        canonical_value="https://blog2.invalid",
        ips=["104.16.10.5"],
        historical_ips=["104.16.10.5"],
        nameservers=["ada.ns.cloudflare.com", "ns01.domaincontrol.com"],
        cdn_providers=["cloudflare"],
        evidence_ids=[str(uuid4())],
    )

    rep = extract_infrastructure_edges([b_a, b_b, c_1, c_2])
    expected_types = set(EdgeType)
    observed_types = {e.edge_type for e in rep.edges}
    assert expected_types == observed_types, f"Missing: {expected_types - observed_types}"

    for edge in rep.edges:
        assert edge.evidence, f"Empty evidence on {edge.edge_type}"
        assert edge.evidence.get("src_evidence_ids"), (
            f"Missing src_evidence_ids on {edge.edge_type}"
        )
        assert edge.evidence.get("dst_evidence_ids"), (
            f"Missing dst_evidence_ids on {edge.edge_type}"
        )
        signal_keys = set(edge.evidence.keys()) - {
            "src_evidence_ids",
            "dst_evidence_ids",
            "cdn_corroborated",
        }
        assert signal_keys, f"No signal proof key in {edge.evidence}"

    hist = [e for e in rep.edges if e.edge_type == EdgeType.HISTORICAL_IP]
    assert hist and all(e.strength == EdgeStrength.WEAK for e in hist)

    # Commodity-only pair emits zero edges and increments suppression counter
    assert not any({e.src_indicator_id, e.dst_indicator_id} == {"c1", "c2"} for e in rep.edges)
    assert rep.suppressed_cdn_ip_edges == 1


# ---------------------------------------------------------------------------
# 6.7.9-6.7.14 -- RS-01 & RS-02 Scoring Unit Checks
# ---------------------------------------------------------------------------


def test_rs01_rs02_raw_50_weighted_60_high_explanations_and_replay() -> None:
    """6.7.9-6.7.14: raw 50%, weighted 60%, High, non-empty explanations, replay, RS-02."""
    ref = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)
    v1_cfg = parse_ruleset_yaml(_ORACLE_V1_YAML)
    v2_cfg = parse_ruleset_yaml(_ORACLE_V2_YAML)
    snap = {
        "payment": {
            "info_found": True,
            "anonymous_transfer": True,
            "bank_details_found": True,
            "personal_bank_account": False,
            "modes": ["upi"],
        }
    }

    res_v1 = RiskScoringEngine(v1_cfg).score(snap, reference_time=ref)
    assert res_v1.overall.raw_percentage == 50.0
    assert res_v1.overall.percentage == 60.0
    assert res_v1.payment.raw_percentage == 50.0
    assert res_v1.payment.percentage == 60.0
    assert res_v1.final_level == RiskLevel.HIGH
    assert all(f.explanation.strip() for f in res_v1.overall.flags if f.triggered)

    # 6.7.13: replay with v1 + persisted input_snapshot matches even after v2 changes weights
    res_v2 = RiskScoringEngine(v2_cfg).score(snap, reference_time=ref)
    assert res_v2.overall.percentage == 90.0
    replay_v1 = RiskScoringEngine(v1_cfg).score(res_v1.input_snapshot)
    assert replay_v1.overall.raw_percentage == res_v1.overall.raw_percentage == 50.0
    assert replay_v1.overall.percentage == res_v1.overall.percentage == 60.0
    assert replay_v1.final_level == res_v1.final_level == RiskLevel.HIGH
    assert replay_v1.snapshot_sha256 == res_v1.snapshot_sha256

    # 6.7.12: every rule in default ruleset renders non-empty explanation when triggered
    default_cfg = load_ruleset()
    assert all(r.explain.strip() for r in default_cfg.rules)
    default_engine = RiskScoringEngine(default_cfg)
    full_snap = {
        "payment": {
            "info_found": True,
            "anonymous_transfer": True,
            "bank_details_found": True,
            "personal_bank_account": True,
            "modes": ["upi", "gift_cards"],
        },
        "domain": {
            "created_at": "2026-12-02T10:00:00Z",
            "lookalike_checked": True,
            "is_lookalike": True,
        },
        "content": {
            "analyzed": True,
            "fake_govt_or_institutional_identity": True,
            "claimed_entity": "State Bank",
            "unrealistic_offers": True,
            "urgent_demands": True,
            "sensitive_data_requested": True,
        },
        "intelligence": {"checked": True, "prior_ncrp_complaints": 3},
    }
    full_res = default_engine.score(full_snap, reference_time=ref)
    triggered = [f for f in full_res.overall.flags if f.triggered]
    assert len(triggered) >= 8
    assert all(f.explanation.strip() for f in triggered)

    # 6.7.14: RS-02 job-fraud, legitimate/whitelisted, ambiguous/evidence-free
    job_res = default_engine.score(
        {
            "payment": {
                "info_found": True,
                "anonymous_transfer": True,
                "personal_bank_account": True,
                "bank_details_found": True,
                "embedded_in_image_or_raw_text": True,
                "modes": ["upi"],
            },
            "content": {
                "analyzed": True,
                "unrealistic_offers": True,
                "urgent_demands": True,
                "misleading_claims": True,
                "sensitive_data_requested": True,
                "fake_support_contact": True,
                "high_risk_keywords": True,
            },
            "domain": {"created_at": "2026-12-20T10:00:00Z"},
        },
        reference_time=ref,
    )
    assert job_res.final_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    wl_res = default_engine.score(
        {
            "indicator": {"is_whitelisted": True},
            "payment": {"info_found": True, "anonymous_transfer": True},
            "content": {"analyzed": True, "fake_govt_or_institutional_identity": True},
        },
        reference_time=ref,
    )
    assert wl_res.notice_blocked is True
    assert wl_res.status == "Whitelist conflict, mandatory review"
    assert wl_res.recommended_action != ActionRecommendation.NOTICE

    amb_res = default_engine.score({}, reference_time=ref)
    assert amb_res.final_level == RiskLevel.UNKNOWN
    assert amb_res.overall.insufficient_evidence is True
    assert amb_res.recommended_action == ActionRecommendation.VERIFY


# ---------------------------------------------------------------------------
# Live Integration Tests (Disposable PostgreSQL + OPA + Real CA-01 WORM)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
async def test_live_gr02_historical_intel_explicit_and_scope() -> None:
    """6.4.8, 6.4.10, 6.4.11: live graph explicit historical-intel flag, evidence & scoping."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    sm = get_app_sessionmaker()

    id_a, id_b, id_other = uuid4(), uuid4(), uuid4()
    edge_ab, edge_ao = uuid4(), uuid4()
    obs_hist_id = uuid4()
    async with sm.begin() as db:
        db.add_all(
            [
                Indicator(
                    id=id_a,
                    indicator_type="url",
                    canonical_value=f"https://gr02-a-{id_a.hex[:6]}.invalid/",
                    unit="cyber-chennai",
                    district="chennai",
                ),
                Indicator(
                    id=id_b,
                    indicator_type="url",
                    canonical_value=f"https://gr02-b-{id_b.hex[:6]}.invalid/",
                    unit="cyber-chennai",
                    district="chennai",
                ),
                Indicator(
                    id=id_other,
                    indicator_type="url",
                    canonical_value=f"https://gr02-other-{id_other.hex[:6]}.invalid/",
                    unit="cyber-madurai",
                    district="madurai",
                ),
            ]
        )
        await db.flush()
        db.add_all(
            [
                Edge(
                    id=edge_ab,
                    src_indicator_id=id_a,
                    dst_indicator_id=id_b,
                    edge_type="shared_vpa",
                    strength="exact",
                    weight=1.0,
                    evidence_ref={
                        "vpas": ["mule@okaxis"],
                        "src_evidence_ids": [str(uuid4())],
                        "dst_evidence_ids": [str(uuid4())],
                    },
                ),
                Edge(
                    id=edge_ao,
                    src_indicator_id=id_a,
                    dst_indicator_id=id_other,
                    edge_type="shared_vpa",
                    strength="exact",
                    weight=1.0,
                    evidence_ref={"vpas": ["secret-other"]},
                ),
            ]
        )

    tok_ch = _make_token(priv, user_id="p13b-analyst-ch", role="analyst")
    tok_md = _make_token(
        priv,
        user_id="p13b-analyst-md",
        role="analyst",
        unit="cyber-madurai",
        district="madurai",
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r1 = await client.get(
                f"/v1/indicators/{id_a}/graph",
                headers={"Authorization": f"Bearer {tok_ch}"},
            )
            assert r1.status_code == 200, r1.text
            g1 = r1.json()
            assert g1["historical_intel_available"] is False
            assert g1["historical_intel_status"] == "unavailable"
            assert "unavailable" in g1["historical_intel_note"].lower()
            assert str(id_other) not in r1.text
            assert "secret-other" not in r1.text
            assert g1["stats"]["edge_count"] == 1
            assert g1["elements"]["edges"][0]["data"]["evidence_ref"]["vpas"] == ["mule@okaxis"]

            # Out-of-scope user denied
            r_deny = await client.get(
                f"/v1/indicators/{id_a}/graph",
                headers={"Authorization": f"Bearer {tok_md}"},
            )
            assert r_deny.status_code == 403

            # Empty provider responses cannot establish historical coverage.
            async with sm.begin() as db:
                db.add(
                    Observation(
                        indicator_id=id_a,
                        source="fixture",
                        observation_type="historical_dns",
                        payload={"historical_ips": []},
                    )
                )
            empty = await client.get(
                f"/v1/indicators/{id_a}/graph", headers={"Authorization": f"Bearer {tok_ch}"}
            )
            assert empty.json()["historical_intel_status"] == "unavailable"
            # Once historical DNS observation exists, status flips explicitly to available
            async with sm.begin() as db:
                db.add(
                    Observation(
                        id=obs_hist_id,
                        indicator_id=id_a,
                        source="ti:mock_domain_intel",
                        observation_type="historical_dns",
                        payload={"historical_ips": ["203.0.113.99"]},
                    )
                )
            r2 = await client.get(
                f"/v1/indicators/{id_a}/graph",
                headers={"Authorization": f"Bearer {tok_ch}"},
            )
            assert r2.status_code == 200, r2.text
            g2 = r2.json()
            assert g2["historical_intel_available"] is True
            assert g2["historical_intel_status"] == "available"
    finally:
        app.dependency_overrides.clear()
        async with sm.begin() as cleanup:
            await cleanup.execute(delete(Observation).where(Observation.id == obs_hist_id))
            await cleanup.execute(delete(Edge).where(Edge.id.in_([edge_ab, edge_ao])))
            await cleanup.execute(delete(Indicator).where(Indicator.id.in_([id_a, id_b, id_other])))


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
async def test_live_ca01_real_playwright_capture_and_evidence_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """6.5.1-6.5.4: verify real Playwright capture record + local WORM storage via Evidence API."""
    rec_path_raw = os.environ.get("TRACE_CA01_RECORD", "").strip()
    if not rec_path_raw:
        pytest.skip("TRACE_CA01_RECORD not set (run live Playwright CA-01 capture first)")
    rec_path = Path(rec_path_raw)
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    ev_root = rec_path.parent
    store = WORMStore(ev_root)

    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(ev_root))
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    monkeypatch.setenv("TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", rec["pub_key_hex"])

    # 6.5.1 redirect + final URL
    assert rec["target_url"] == "http://scam-range.test:8000/sites/syn001-job"
    assert rec["final_url"] == "http://scam-range.test:8000/sites/syn001-job-info"
    statuses = [h["status"] for h in rec["redirect_chain"]]
    assert 302 in statuses and 200 in statuses

    # 6.5.2 status, title, visible text, UTC timestamp
    assert rec["http_status"] == 200
    assert "SYN-001 Job Offer Verification" in rec["title"]
    assert "registration fee via UPI" in rec["visible_text"]
    assert datetime.fromisoformat(rec["captured_at_utc"]).tzinfo is not None

    # 6.5.3 PNG screenshot opens cleanly & manifest signature verifies
    shot_entry = next(
        a for a in rec["artefacts"] if a["artifact_type"] == "screenshot_in-mobile_full"
    )
    shot_bytes = store.read_verified(shot_entry["storage_key"], shot_entry["sha256"])
    assert shot_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    assert shot_bytes[12:16] == b"IHDR"
    w, h = struct.unpack(">II", shot_bytes[16:24])
    assert w > 0 and h > 0
    assert hashlib.sha256(shot_bytes).hexdigest() == shot_entry["sha256"]

    manifest_raw = store.read_verified(rec["manifest_storage_key"], rec["manifest_sha256"])
    from trace_evidence import CaptureManifest

    manifest_obj = CaptureManifest.model_validate_json(manifest_raw)
    v_res = verify_manifest_and_artefacts(
        manifest_obj, store, trusted_public_keys_hex={rec["pub_key_hex"]}
    )
    assert v_res.valid is True, v_res

    # 6.5.4 local WORM evidence storage exposed via FastAPI Evidence API
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    sm = get_app_sessionmaker()
    ind_id = uuid4()
    cap_id = UUID(rec["capture_id"])
    job_id = UUID(rec["job_id"])
    async with sm.begin() as db:
        db.add(
            Indicator(
                id=ind_id,
                indicator_type="url",
                canonical_value=f"http://scam-range.test:8000/sites/syn001-job?t={ind_id.hex[:6]}",
                unit="cyber-chennai",
                district="chennai",
            )
        )
        await db.flush()
        db.add(
            Capture(
                id=cap_id,
                job_id=job_id,
                indicator_id=ind_id,
                target_url=rec["target_url"],
                final_url=rec["final_url"],
                http_status=rec["http_status"],
                title=rec["title"],
                redirect_chain=rec["redirect_chain"],
                page_flags=rec["page_flags"],
                captured_at=datetime.fromisoformat(rec["captured_at_utc"]),
            )
        )
        await db.flush()
        for a in rec["artefacts"]:
            is_manifest = a["artifact_type"] == "manifest"
            db.add(
                Artifact(
                    capture_id=cap_id,
                    artifact_type=a["artifact_type"],
                    sha256=a["sha256"],
                    storage_uri=a["storage_key"],
                    size_bytes=a["size_bytes"],
                    ed25519_sig_hex=rec["manifest_sig_hex"] if is_manifest else None,
                    quarantine_status="clean",
                )
            )

    tok = _make_token(priv, user_id="p13b-analyst-ev", role="analyst")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_ver = await client.get(
                f"/v1/evidence/{cap_id}/verify",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r_ver.status_code == 200, r_ver.text
            assert r_ver.json()["valid"] is True

            r_man = await client.get(
                f"/v1/evidence/{cap_id}/manifest",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r_man.status_code == 200, r_man.text
            assert r_man.json()["manifest_sha256"] == rec["manifest_sha256"]

            r_shot = await client.get(
                f"/v1/evidence/{cap_id}/artefacts/{shot_entry['sha256']}",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r_shot.status_code == 200, r_shot.text
            assert r_shot.content == shot_bytes
    finally:
        app.dependency_overrides.clear()
        async with sm.begin() as cleanup:
            await cleanup.execute(delete(Artifact).where(Artifact.capture_id == cap_id))
            await cleanup.execute(delete(Capture).where(Capture.id == cap_id))
            await cleanup.execute(delete(Indicator).where(Indicator.id == ind_id))


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
async def test_live_rs01_explain_replay_and_ai_vs_human_separation() -> None:
    """6.7.9-6.7.13 & 6.7.15: live explain API raw=50/weighted=60/High, replay, AI vs human."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    sm = get_app_sessionmaker()

    ref = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)
    v1_cfg = parse_ruleset_yaml(_ORACLE_V1_YAML)
    res_v1 = RiskScoringEngine(v1_cfg).score(
        {
            "payment": {
                "info_found": True,
                "anonymous_transfer": True,
                "bank_details_found": True,
                "personal_bank_account": False,
                "modes": ["upi"],
            }
        },
        reference_time=ref,
    )

    ind_id, cap_id, ass_id = uuid4(), uuid4(), uuid4()
    cv1_id, cv2_id = uuid4(), uuid4()
    async with sm.begin() as db:
        db.add_all(
            [
                ConfigVersion(
                    id=cv1_id,
                    config_type="ruleset",
                    version_tag=f"2027.01.01-oracle-{cv1_id.hex[:6]}",
                    sha256=hashlib.sha256(_ORACLE_V1_YAML.encode()).hexdigest(),
                    payload={"ruleset": "syn001-oracle-v1", "yaml_content": _ORACLE_V1_YAML},
                    published_by="cfg-admin",
                ),
                ConfigVersion(
                    id=cv2_id,
                    config_type="ruleset",
                    version_tag=f"2027.02.01-oracle-{cv2_id.hex[:6]}",
                    sha256=hashlib.sha256(_ORACLE_V2_YAML.encode()).hexdigest(),
                    payload={"ruleset": "syn001-oracle-v1", "yaml_content": _ORACLE_V2_YAML},
                    published_by="cfg-admin",
                ),
                Indicator(
                    id=ind_id,
                    indicator_type="url",
                    canonical_value=f"https://rs01-{ind_id.hex[:6]}.invalid/job",
                    unit="cyber-chennai",
                    district="chennai",
                ),
            ]
        )
        await db.flush()
        db.add(
            Capture(
                id=cap_id,
                job_id=uuid4(),
                indicator_id=ind_id,
                target_url=f"https://rs01-{ind_id.hex[:6]}.invalid/job",
                final_url=f"https://rs01-{ind_id.hex[:6]}.invalid/job-info",
                http_status=200,
                captured_at=ref,
            )
        )
        await db.flush()
        db.add(
            Assessment(
                id=ass_id,
                indicator_id=ind_id,
                capture_id=cap_id,
                unit="cyber-chennai",
                district="chennai",
                ruleset_version=v1_cfg.version,
                fraud_category="job_recruitment_scam",
                risk_score=res_v1.overall.percentage,
                verification_status="pending",
                rationale={
                    "capture_id": str(cap_id),
                    "final_level": res_v1.final_level.value,
                    "status": res_v1.status,
                    "recommended_action": res_v1.recommended_action.value,
                    "payment": res_v1.payment.model_dump(mode="json"),
                    "overall": res_v1.overall.model_dump(mode="json"),
                    "classification": {
                        "primary_category": "job_recruitment_scam",
                        "website_type": "Job/recruitment site",
                        "fraud_type": "Suspected fake job/recruitment",
                        "confidence": 0.80,
                    },
                    "input_snapshot": res_v1.input_snapshot,
                    "snapshot_sha256": res_v1.snapshot_sha256,
                },
            )
        )

    tok_sup = _make_token(priv, user_id="p13b-sup-rs01", role="supervisor")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_exp = await client.get(
                f"/v1/assessments/{ass_id}/explain",
                headers={"Authorization": f"Bearer {tok_sup}"},
            )
            assert r_exp.status_code == 200, r_exp.text
            exp = r_exp.json()
            assert exp["raw_red_flag_percentage"] == 50.0
            assert exp["risk_score"] == 60.0
            assert exp["final_level"] == "high"
            assert exp["ruleset_version"] == "2027.01.01-oracle"
            trig = [f for f in exp["overall"]["flags"] if f["triggered"]]
            assert [f["id"] for f in trig] == ["P01"]
            assert trig[0]["explanation"].strip()
            assert trig[0]["description"].strip()
            assert trig[0]["evidence_id"] == str(cap_id)

            # Historical replay using the persisted v1 ruleset ConfigVersion row
            async with sm() as db:
                stored_v1 = (
                    await db.execute(select(ConfigVersion).where(ConfigVersion.id == cv1_id))
                ).scalar_one()
                stored_ass = (
                    await db.execute(select(Assessment).where(Assessment.id == ass_id))
                ).scalar_one()
            replay_cfg = parse_ruleset_yaml(stored_v1.payload["yaml_content"])
            replay = RiskScoringEngine(replay_cfg).score(stored_ass.rationale["input_snapshot"])
            assert replay.overall.raw_percentage == 50.0
            assert replay.overall.percentage == 60.0
            assert replay.final_level == RiskLevel.HIGH
            assert replay.snapshot_sha256 == stored_ass.rationale["snapshot_sha256"]

            # 6.7.15: While pending, AI recommendation stays distinct from human verification
            r_before = await client.get(
                f"/v1/indicators/{ind_id}",
                headers={"Authorization": f"Bearer {tok_sup}"},
            )
            assert r_before.status_code == 200, r_before.text
            before = r_before.json()
            assert before["human_verification_status"] == "pending"
            assert before["fraud_type_verified"] is None
            assert before["website_type_ai"] == "Job/recruitment site"
            assert before["fraud_type_ai"] == "Suspected fake job/recruitment"
            assert before["ai_confidence"] == 0.80

            r_ver = await client.post(
                "/v1/verifications",
                headers={"Authorization": f"Bearer {tok_sup}"},
                json={
                    "assessment_id": str(ass_id),
                    "decision": "confirmed",
                    "final_category": "customer_care_impersonation",
                    "confirmed_flags": ["P01"],
                    "rejected_flags": [],
                    "supporting_evidence_ids": [str(cap_id)],
                    "remarks": "Human reviewed distinct category",
                },
            )
            assert r_ver.status_code == 200, r_ver.text

            r_after = await client.get(
                f"/v1/indicators/{ind_id}",
                headers={"Authorization": f"Bearer {tok_sup}"},
            )
            assert r_after.status_code == 200, r_after.text
            after = r_after.json()
            assert after["human_verification_status"] == "confirmed"
            assert after["fraud_type_verified"] == "customer_care_impersonation"
            assert after["website_type_ai"] == "Job/recruitment site"
            assert after["fraud_type_ai"] == "Suspected fake job/recruitment"
            assert after["reviewer_remarks"] == "Human reviewed distinct category"
    finally:
        app.dependency_overrides.clear()
        async with sm.begin() as cleanup:
            await cleanup.execute(delete(Verification).where(Verification.assessment_id == ass_id))
            await cleanup.execute(delete(Assessment).where(Assessment.id == ass_id))
            await cleanup.execute(delete(Capture).where(Capture.id == cap_id))
            await cleanup.execute(delete(Indicator).where(Indicator.id == ind_id))
            await cleanup.execute(
                delete(ConfigVersion).where(ConfigVersion.id.in_([cv1_id, cv2_id]))
            )
