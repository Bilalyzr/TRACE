"""Integration tests for Phase 5 Scoring APIs, Dry-Run Preview, Calibration, and PAY-9 Promotion."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import Edge, Indicator, Verification, get_app_sessionmaker
from trace_api.main import app
from trace_api.services import persist_scored_assessment, promote_payment_indicators
from trace_worker_core.payment import analyze_payment

from trace_scoring import RiskScoringEngine

pytestmark = pytest.mark.usefixtures("isolated_database")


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
        headers={"kid": "test-kid-p5"},
    )


@pytest.mark.asyncio
async def test_phase5_payment_promotion_explain_dry_run_and_calibration() -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    analyst_tok = _token(rsa_priv, user_id="usr-anl-p5", role="analyst")
    other_unit_tok = _token(rsa_priv, user_id="usr-anl-mdu", role="analyst", unit="cyber-madurai")
    cfg_tok = _token(rsa_priv, user_id="usr-cfg-p5", role="config_admin")

    crypto_html = """
    <html><body>
      <h1>Crypto-Only Membership Deposit</h1>
      <p>Send BTC 195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo or
      ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
      or TRON TGEJrm7CGCH1qNWpZJiPDi8RcbLFytoGa2</p>
    </body></html>
    """
    gift_html = """
    <html><body>
      <h1>Fast-Track Verification via Gift Card</h1>
      <p>Submit two Amazon Pay or Google Play gift card codes.</p>
    </body></html>
    """
    pay_09 = analyze_payment(
        site_url="http://scam-range:8099/sites/09-crypto-only",
        dom_html=crypto_html,
    )
    pay_08 = analyze_payment(
        site_url="http://scam-range:8099/sites/08-gift-cards",
        dom_html=gift_html,
    )
    assert "P11" in pay_09.red_flags_triggered
    assert "P12" in pay_08.red_flags_triggered

    engine = RiskScoringEngine()
    score_res = engine.score(
        {"payment": pay_09.scoring_context},
        reference_time=datetime(2026, 12, 20, tzinfo=UTC),
    )

    site_ind_id = uuid4()
    app_sm = get_app_sessionmaker()
    async with app_sm() as sess:
        site_ind = Indicator(
            id=site_ind_id,
            indicator_type="url",
            canonical_value=f"http://scam-range:8099/sites/09-crypto-only?t={site_ind_id}",
            unit="cyber-chennai",
            district="chennai",
        )
        sess.add(site_ind)
        await sess.commit()

        promoted = await promote_payment_indicators(
            sess,
            site_indicator_id=site_ind_id,
            payment_result=pay_09,
            unit="cyber-chennai",
            district="chennai",
        )
        assert len(promoted) >= 3

        edge_count = len(
            (await sess.execute(select(Edge).where(Edge.src_indicator_id == site_ind_id)))
            .scalars()
            .all()
        )
        assert edge_count >= 3

        assessment = await persist_scored_assessment(
            sess,
            indicator_id=site_ind_id,
            score_result=score_res,
            fraud_category="crypto_ponzi_fraud",
            classification_payload={"primary_category": "crypto_ponzi_fraud", "confidence": 0.91},
            unit="cyber-chennai",
            district="chennai",
            model_version="qwen3-8b-instruct",
            prompt_template_hash="b" * 64,
        )
        sess.add(
            Verification(
                id=uuid4(),
                assessment_id=assessment.id,
                verifier_id="usr-sup-p5",
                decision="confirmed",
                notes="Verified crypto deposit trap",
            )
        )
        await sess.commit()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Cross-unit ABAC blocks /explain
            r_xunit = await client.get(
                f"/v1/assessments/{assessment.id}/explain",
                headers={"Authorization": f"Bearer {other_unit_tok}"},
            )
            assert r_xunit.status_code == 403

            # 2. Same-unit analyst gets reproducible explanation & snapshot SHA-256
            r_exp = await client.get(
                f"/v1/assessments/{assessment.id}/explain",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_exp.status_code == 200
            exp_body = r_exp.json()
            assert exp_body["ruleset_version"] == engine.ruleset.version
            assert exp_body["snapshot_sha256"] == score_res.snapshot_sha256

            # 3. Analyst cannot dry-run config; config_admin can
            cand_yaml = """
ruleset: tn-ccw-default
version: "2026.12.99-rc1"
rules:
  - id: P11
    group: payment
    title: Crypto-only
    applicable: "payment.info_found == true"
    condition: "'crypto' in payment.modes"
    weight: 20
    explain: "Crypto payment"
"""
            r_dry_den = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": cand_yaml, "limit": 10},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_dry_den.status_code == 403

            r_dry_ok = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": cand_yaml, "limit": 10},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_dry_ok.status_code == 200
            dry_json = r_dry_ok.json()
            assert dry_json["candidate_ruleset_version"] == "2026.12.99-rc1"
            assert dry_json["total_replayed"] >= 1

            # 4. Calibration report aggregates against human Verification rows
            r_cal = await client.get(
                "/v1/assessments/calibration",
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_cal.status_code == 200
            assert engine.ruleset.version in r_cal.json()["versions"]
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_pa02_p01_weight_three_scores_60_percent() -> None:
    """PA-02: publish ruleset with P01 weight=3 (vs P02 weight=2), trigger P01 only -> 60.0%."""
    from trace_scoring import parse_ruleset_yaml

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())
    cfg_tok = _token(rsa_priv, user_id="usr-cfg-pa02", role="config_admin")

    pa02_yaml = """
ruleset: pa02-payment-test
version: "2027.01.01-pa02"
rules:
  - id: P01
    group: payment
    title: Individual UPI VPA
    applicable: "payment.info_found == true"
    condition: "'upi' in payment.modes"
    weight: 3
    explain: "UPI mode detected"
  - id: P02
    group: payment
    title: Gift card / voucher
    applicable: "payment.info_found == true"
    condition: "'gift_card' in payment.modes"
    weight: 2
    explain: "Gift card detected"
"""
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            pub = await client.post(
                "/v1/config/rulesets/publish",
                json={"yaml_content": pa02_yaml},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert pub.status_code == 201
            parsed = parse_ruleset_yaml(pa02_yaml)
            pa02_engine = RiskScoringEngine(parsed)
            score = pa02_engine.score({"payment": {"info_found": True, "modes": ["upi"]}})
            assert score.payment.percentage == 60.0
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_rs01_rule_weight_change_changes_score() -> None:
    """RS-01: changing rule P01 weight changes computed payment/overall score via engine & API."""
    from trace_api.db import Assessment, ConfigVersion

    from trace_scoring import parse_ruleset_yaml

    tag = uuid4().hex[:8]
    v1_ver = f"2027.01.01-rs01-v1-{tag}"
    v2_ver = f"2027.01.01-rs01-v2-{tag}"
    v1_yaml = f"""
ruleset: rs01-delta-test
version: "{v1_ver}"
rules:
  - id: P01
    group: payment
    title: Anonymous fund transfer
    applicable: "payment.info_found == true"
    condition: "payment.anonymous_transfer == true"
    weight: 2
    explain: "Anonymous transfer"
  - id: P02
    group: payment
    title: Personal bank account
    applicable: "payment.info_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 2
    explain: "Personal bank account"
"""
    v2_yaml = v1_yaml.replace(v1_ver, v2_ver).replace(
        'weight: 2\n    explain: "Anonymous transfer"',
        'weight: 5\n    explain: "Anonymous transfer"',
    )
    snap = {
        "payment": {
            "info_found": True,
            "anonymous_transfer": True,
            "personal_bank_account": False,
        }
    }
    s1 = RiskScoringEngine(parse_ruleset_yaml(v1_yaml)).score(snap)
    s2 = RiskScoringEngine(parse_ruleset_yaml(v2_yaml)).score(snap)
    assert s1.payment.percentage == 50.0
    assert s2.payment.percentage == round((5.0 / 7.0) * 100.0, 2)
    assert s1.payment.percentage != s2.payment.percentage

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())
    cfg_tok = _token(rsa_priv, user_id="usr-cfg-rs01", role="config_admin")

    ind_id = uuid4()
    ass: Assessment | None = None
    sessions = get_app_sessionmaker()
    try:
        async with sessions() as sess:
            sess.add(
                Indicator(
                    id=ind_id,
                    indicator_type="url",
                    canonical_value=f"https://rs01-{tag}.example.in/",
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            await sess.flush()
            ass = await persist_scored_assessment(
                sess,
                indicator_id=ind_id,
                score_result=s1,
                fraud_category="investment_trading_scam",
                classification_payload={"primary_category": "investment_trading_scam"},
                unit="cyber-chennai",
                district="chennai",
                model_version="qwen3-8b-instruct",
                prompt_template_hash="a" * 64,
            )

        assert ass is not None
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            pub1 = await client.post(
                "/v1/config/rulesets/publish",
                json={"yaml_content": v1_yaml},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert pub1.status_code == 201
            dry1 = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": v1_yaml, "limit": 50},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert dry1.status_code == 200
            pct_v1 = next(
                d["new_percentage"]
                for d in dry1.json()["deltas"]
                if d["assessment_id"] == str(ass.id)
            )

            pub2 = await client.post(
                "/v1/config/rulesets/publish",
                json={"yaml_content": v2_yaml},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert pub2.status_code == 201
            dry2 = await client.post(
                "/v1/config/rulesets/dry-run",
                json={"yaml_content": v2_yaml, "limit": 50},
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert dry2.status_code == 200
            pct_v2 = next(
                d["new_percentage"]
                for d in dry2.json()["deltas"]
                if d["assessment_id"] == str(ass.id)
            )
            assert pct_v1 == 50.0
            assert pct_v2 == round((5.0 / 7.0) * 100.0, 2)
            assert pct_v1 != pct_v2
    finally:
        app.dependency_overrides.clear()
        async with sessions.begin() as cleanup:
            row = await cleanup.get(Indicator, ind_id)
            if row is not None:
                await cleanup.delete(row)
            cfg_rows = (
                (
                    await cleanup.execute(
                        select(ConfigVersion).where(ConfigVersion.version_tag.in_([v1_ver, v2_ver]))
                    )
                )
                .scalars()
                .all()
            )
            for cr in cfg_rows:
                await cleanup.delete(cr)
