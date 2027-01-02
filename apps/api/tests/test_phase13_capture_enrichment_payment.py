"""Phase 13 (P1.2-P1.5 / 13.1-13.9): Capture, Domain/TI Enrichment & Payment Intelligence."""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import openpyxl
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from trace_api.auth import JWKSCache, get_jwks_cache
from trace_api.compliance import compute_domain_age_days
from trace_api.config import get_settings
from trace_api.db.models import Assessment, Capture, Indicator, Observation
from trace_api.main import app
from trace_worker_core.durable_activities import enrichment
from trace_worker_core.durable_bridge import verify_capture
from trace_worker_core.payment import analyze_payment
from trace_worker_core.workflows.activities import CoreWorkflowActivities
from trace_worker_core.workflows.models import CaptureOutcome, IndicatorWorkflowInput

from trace_connectors import (
    MockBlacklistConnector,
    load_connectors_overrides,
    write_connectors_runtime_config,
)
from trace_domain import (
    CollectResult,
    EnrichRequest,
    EnrichResult,
    FailureCode,
    IndicatorType,
)
from trace_evidence import (
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    sign_nats_envelope,
)
from trace_scoring import RiskLevel, RiskScoringEngine, load_ruleset, parse_ruleset_yaml

_MANIFEST_PATH = Path(__file__).resolve().parents[3] / "eval" / "fixtures" / "syn001_manifest.yaml"


def _load_manifest() -> dict[str, Any]:
    return dict(yaml.safe_load(_MANIFEST_PATH.read_text(encoding="utf-8")) or {})


# ---------------------------------------------------------------------------
# Workstream A: Capture & All 10 Failure Scenarios (CA-01, CA-02, CA-03)
# ---------------------------------------------------------------------------


def test_ws_a_all_10_failure_fixtures_never_produce_clean_finding() -> None:
    """CA-02: All 10 failure scenarios classify cleanly and never return None."""
    from trace_worker_enclave.collector import classify_failure_detail

    scenarios: list[tuple[str, dict[str, Any], FailureCode, str]] = [
        (
            "Unavailable",
            {"http_status": 404, "html": "<html>Not found</html>", "url": "http://u.test/"},
            FailureCode.F01_UNAVAILABLE,
            "page_unavailable",
        ),
        (
            "Login required",
            {
                "http_status": 200,
                "html": "<html>Sign in to your account to continue</html>",
                "url": "http://l.test/",
            },
            FailureCode.F02_LOGIN_REQUIRED,
            "login_required",
        ),
        (
            "Private/restricted",
            {
                "http_status": 200,
                "html": "<html>This account is private.</html>",
                "url": "http://p.test/",
            },
            FailureCode.F02_LOGIN_REQUIRED,
            "private_profile",
        ),
        (
            "Suspended",
            {
                "http_status": 200,
                "html": "<html><h1>Account Suspended</h1></html>",
                "url": "http://s.test/",
            },
            FailureCode.F08_HTTP_4XX_FORBIDDEN,
            "account_suspended",
        ),
        (
            "Denied",
            {"http_status": 403, "html": "<html>Access denied</html>", "url": "http://d.test/"},
            FailureCode.F08_HTTP_4XX_FORBIDDEN,
            "access_denied",
        ),
        (
            "Challenge encountered",
            {
                "http_status": 200,
                "html": "<html><div class='cf-turnstile'>Verify you are human</div></html>",
                "url": "http://c.test/",
            },
            FailureCode.F06_CAPTCHA_BOT_PROTECTION,
            "captcha_bot_protection",
        ),
        (
            "Geographically restricted",
            {
                "http_status": 451,
                "html": "<html>Unavailable in your region</html>",
                "url": "http://g.test/",
            },
            FailureCode.F07_GEO_BLOCKED,
            "geo_blocked",
        ),
        (
            "Timeout",
            {"http_status": None, "html": "", "url": "http://t.test/", "error_text": "Timed out"},
            FailureCode.F04_TIMEOUT,
            "timeout",
        ),
        (
            "Expired",
            {
                "http_status": 200,
                "html": "<html>This domain has expired.</html>",
                "url": "http://e.test/",
            },
            FailureCode.F03_DNS_NXDOMAIN,
            "domain_expired",
        ),
        (
            "DNS failure",
            {
                "http_status": None,
                "html": "",
                "url": "http://n.test/",
                "error_text": "net::ERR_NAME_NOT_RESOLVED",
            },
            FailureCode.F03_DNS_NXDOMAIN,
            "dns_failure",
        ),
    ]
    path = Path(__file__).resolve().parents[3] / "eval/fixtures/syn001_manifest.yaml"
    cases = yaml.safe_load(path.read_text(encoding="utf-8"))["ca02_failure_fixtures"]
    assert len(cases) == len(scenarios) == 10
    for case, (label, kwargs, exp_code, exp_detail) in zip(cases, scenarios, strict=True):
        assert case["produces_clean_finding"] is False
        assert case["http_status"] == kwargs["http_status"]
        assert case["expected_failure_code"] == exp_code.value
        assert case["expected_detail"] == exp_detail
        kwargs["url"] = case["url"]
        code, detail = classify_failure_detail(**kwargs)
        assert code == exp_code, f"{label}: expected {exp_code}, got {code}"
        assert detail == exp_detail, f"{label}: expected {exp_detail}, got {detail}"


def test_ws_a_failed_capture_manifest_verified_without_dom(tmp_path: Path) -> None:
    """verify_capture(..., require_dom=False) accepts signed failed captures lacking dom_html."""
    store = WORMStore(tmp_path / "worm")
    key = ed25519.Ed25519PrivateKey.generate()
    pub_hex = (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    jid = uuid4()
    cid = uuid4()
    note = store.write_bytes(b"timeout", namespace="evidence", ext="txt")
    manifest = build_and_sign_manifest(
        capture_id=cid,
        job_id=jid,
        target_url="http://trace-unavailable.test/offer",
        final_url="http://trace-unavailable.test/offer",
        artefacts=[
            EvidenceArtifactEntry(
                artifact_type="visible_text",
                filename="visible.txt",
                storage_key=note.storage_key,
                sha256=note.sha256,
                size_bytes=note.size_bytes,
            )
        ],
        private_key=key,
    )
    m_stored = store.write_bytes(
        manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
    )
    from pydantic import AnyHttpUrl

    res = CollectResult(
        job_id=jid,
        url=AnyHttpUrl("http://trace-unavailable.test/offer"),
        success=False,
        http_status=None,
        failure_code=FailureCode.F04_TIMEOUT,
        failure_detail="timeout",
        final_url="http://trace-unavailable.test/offer",
        manifest_sha256=m_stored.sha256,
        manifest_uri=m_stored.storage_key,
    )
    with pytest.raises(ValueError, match="invalid capture"):
        verify_capture(store, res, pub_hex, require_dom=True)
    verified, size = verify_capture(store, res, pub_hex, require_dom=False)
    assert verified.capture_id == cid and size > 0


# ---------------------------------------------------------------------------
# Workstream B: Domain Enrichment, Connector Config Propagation & TI-01
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ws_b_connector_config_propagation_mock_guard_and_ti_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EN-01/TI-01: runtime config propagates to enclave; mocks blocked in operational mode."""
    from trace_worker_enclave.enricher import DomainEnricher
    from trace_worker_enclave.worker import process_enrich_message

    class _LocalOfflineEnricher(DomainEnricher):
        async def query_dns(self, domain: str) -> dict[str, Any]:
            return {"records": {}, "asn_geo": [], "cdn_waf": None}

        async def query_rdap_whois(self, domain: str) -> dict[str, Any]:
            return {"source": "rdap_unavailable"}

        async def query_tls_and_ct(self, domain: str) -> dict[str, Any]:
            return {"tls": {}, "ct_names": []}

    cfg_path = tmp_path / "connectors.json"
    monkeypatch.setenv("TRACE_CONNECTORS_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("TRACE_FROZEN_CLOCK_UTC", "2027-01-01T10:00:00Z")

    # 1. Operational mode rejects enabling mock feeds on write and strips them on read.
    with pytest.raises(ValueError, match="Mock connector"):
        write_connectors_runtime_config(
            {"connectors": [{"name": "mock_blacklist", "enabled": True, "feed_tier": "mock"}]},
            allow_mocks=False,
        )
    cfg_path.write_text(
        json.dumps(
            {
                "enabled": {
                    "internal_ccw": True,
                    "mock_domain_intel": True,
                    "mock_blacklist": True,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("TRACE_ENABLE_MOCK_CONNECTORS", raising=False)
    safe_overrides = load_connectors_overrides()
    assert safe_overrides.get("internal_ccw") is True
    assert "mock_domain_intel" not in safe_overrides
    assert "mock_blacklist" not in safe_overrides

    # 2. Lab/demo mode allows mock connectors to propagate into process_enrich_message().
    monkeypatch.setenv("TRACE_ENABLE_MOCK_CONNECTORS", "1")
    write_connectors_runtime_config(
        {
            "connectors": [
                {"name": "mock_domain_intel", "enabled": True, "feed_tier": "mock"},
                {"name": "mock_blacklist", "enabled": True, "feed_tier": "mock"},
                {"name": "internal_ccw", "enabled": False, "feed_tier": "operational"},
            ]
        },
        allow_mocks=True,
    )
    core_key = ed25519.Ed25519PrivateKey.generate()
    enc_key = ed25519.Ed25519PrivateKey.generate()
    core_pub = (
        core_key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    req = EnrichRequest(job_id=uuid4(), domain="trace-fixture.test")
    req_env = sign_nats_envelope(subject="enrich.request", model=req, private_key=core_key)
    out_bytes = await process_enrich_message(
        req_env.model_dump_json().encode("utf-8"),
        signing_key=enc_key,
        trusted_keys={core_pub},
        enricher=_LocalOfflineEnricher(),
    )
    res_payload = EnrichResult.model_validate(json.loads(out_bytes)["payload"])
    assert res_payload.success is True
    obs_types = {o["source"]: o["observation_type"] for o in res_payload.observations}
    assert obs_types["ti:mock_domain_intel"] == "domain_intel"
    assert obs_types["ti:mock_blacklist"] == "threat_intel"

    # mock_domain_intel populates EnrichmentOutcome and NEVER triggers a false blacklist hit!
    enr, ti = enrichment(res_payload)
    assert enr.registrar == "Fixture Registrar Pvt Ltd"
    assert enr.hosting_provider == "Fixture Host"
    assert enr.ips == ["192.0.2.10"]
    assert enr.hosting_asn == "AS64512"
    assert enr.nameservers == ["ns1.trace-fixture.test", "ns2.trace-fixture.test"]
    assert enr.created_at == "2026-12-02T10:00:00Z"
    assert compute_domain_age_days(enr.created_at) == 30
    assert compute_domain_age_days(None) is None
    assert ti.blacklist_status == "not_found"
    assert ti.matched is False

    # 3. Verify all 5 TI-01 states via MockBlacklistConnector + enrichment()
    conn = MockBlacklistConnector()
    for dom, exp_state in (
        ("pay-scam-confirmed.in", "confirmed_blacklisted"),
        ("pay-scam-reported.in", "reported"),
        ("pay-scam-suspected.in", "suspected"),
        ("legitimate-business.in", "not_found"),
        ("unresolvable-404-domain.in", "unknown"),
    ):
        obs = await conn.lookup(IndicatorType.DOMAIN, dom)
        er = EnrichResult(
            job_id=uuid4(),
            domain=dom,
            success=True,
            observations=[
                {
                    "source": "ti:mock_blacklist",
                    "observation_type": "threat_intel",
                    "payload": obs.model_dump(mode="json"),
                }
            ],
        )
        _, ti_out = enrichment(er)
        assert ti_out.blacklist_status == exp_state


# ---------------------------------------------------------------------------
# Workstream C: All 16 Payment Flags (Pos + Control), Modes & PA-02 Oracle
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ws_c_all_16_payment_flags_positive_and_control_pairs() -> None:
    """PA-01/PA-02: positive & control fixture pairs for P01-P16 + context wiring."""
    from scam_range.assets import generate_upi_qr_png

    # P01 + P13: anonymous/personal QR vs named corporate merchant QR
    anon_qr = generate_upi_qr_png("upi://pay?pa=synthetic@fixture.invalid")
    corp_qr = generate_upi_qr_png("upi://pay?pa=acmecorp@okicici&pn=Acme+Corp+Pvt+Ltd&mc=5411")
    p01_pos = analyze_payment(site_url="https://a.example.in", images=[anon_qr])
    p01_neg = analyze_payment(
        site_url="https://a.example.in",
        images=[corp_qr],
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
    )
    assert "P01" in p01_pos.red_flags_triggered and "P13" in p01_pos.red_flags_triggered
    assert p01_pos.upi_qrs[0].pa == "synthetic@fixture.invalid"
    assert {"upi", "upi_qr", "qr"} <= set(p01_pos.modes)
    assert "P01" not in p01_neg.red_flags_triggered and "P13" not in p01_neg.red_flags_triggered

    # P02: personal savings account vs corporate account
    p02_pos = analyze_payment(
        site_url="https://b.example.in",
        visible_text="Personal bank account 30981234567890 IFSC SBIN0001234",
    )
    p02_neg = analyze_payment(
        site_url="https://b.example.in",
        visible_text="Current account 30981234567890 IFSC SBIN0001234 Acme Corp Pvt Ltd",
    )
    assert "P02" in p02_pos.red_flags_triggered
    assert "P02" not in p02_neg.red_flags_triggered

    # P03 + P04 (via CoreWorkflowActivities context wiring!): unrelated 3rd party vs matching
    acts = CoreWorkflowActivities()
    inp = IndicatorWorkflowInput("ind-p03", "https://c.example.in")
    cap_bad = CaptureOutcome(
        True,
        "https://c.example.in",
        200,
        visible_text="Pay SBI via randomguy99@okicici",
        images_b64=[
            base64.b64encode(
                generate_upi_qr_png("upi://pay?pa=randomguy99@okicici&pn=Ramesh+Sharma")
            ).decode()
        ],
    )
    cap_good = CaptureOutcome(
        True,
        "https://c.example.in",
        200,
        visible_text="Pay Acme Corp via acmecorp.pay@okicici",
        images_b64=[
            base64.b64encode(
                generate_upi_qr_png(
                    "upi://pay?pa=acmecorp.pay@okicici&pn=Acme+Corp+Pvt+Ltd&mc=5411"
                )
            ).decode()
        ],
    )
    out_p03_pos = await acts.run_payment_analysis(inp, cap_bad, claimed_entity="State Bank")
    out_p03_neg = await acts.run_payment_analysis(inp, cap_good, claimed_entity="Acme Corp")
    assert "P03" in out_p03_pos.red_flags and "P04" in out_p03_pos.red_flags
    assert "P03" not in out_p03_neg.red_flags and "P04" not in out_p03_neg.red_flags

    # P05: multiple unrelated VPAs vs single owner across two PSP handles
    p05_pos = analyze_payment(
        site_url="https://d.example.in",
        visible_text="Pay mule1@okicici or mule2@ybl",
    )
    p05_neg = analyze_payment(
        site_url="https://d.example.in",
        visible_text="Pay acmepay@okicici or acmepay@ybl",
    )
    assert "P05" in p05_pos.red_flags_triggered
    assert "P05" not in p05_neg.red_flags_triggered

    # P06: suspicious redirect payment link vs recognized processor
    p06_pos = analyze_payment(
        site_url="https://e.example.in",
        visible_text="Pay at https://evil-pay.top/checkout",
    )
    p06_neg = analyze_payment(
        site_url="https://e.example.in",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        visible_text="Pay at https://rzp.io/l/legit123",
    )
    assert "P06" in p06_pos.red_flags_triggered
    assert "P06" not in p06_neg.red_flags_triggered

    # P07 + P08 + P09 + P10: gateway detection, tri-state auth, mismatch, off-domain checkout
    p07_pos = analyze_payment(
        site_url="https://f.example.in",
        dom_html='<iframe src="https://unknown-pg.invalid/checkout/session"></iframe>',
    )
    assert "P07" in p07_pos.red_flags_triggered
    assert "P08" not in p07_pos.red_flags_triggered
    assert p07_pos.scoring_context["gateway_unauthorised_status"] == "Requires Verification"

    p08_pos = analyze_payment(
        site_url="https://f.example.in",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        confirmed_unauthorised_gateway=True,
        confirmed_unauthorised_gateway_source="internal_ccw_pg_registry",
    )
    assert "P08" in p08_pos.red_flags_triggered
    assert "P07" not in p08_pos.red_flags_triggered
    unsourced = analyze_payment(
        site_url="https://f.example.in",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        confirmed_unauthorised_gateway=True,
        confirmed_unauthorised_gateway_source="  ",
    )
    assert "P08" not in unsourced.red_flags_triggered
    assert unsourced.scoring_context["gateway_unauthorised_status"] == "Requires Verification"
    assert p08_pos.scoring_context["gateway_unauthorised_status"] == "Yes"

    p09_pos = analyze_payment(
        site_url="https://f.example.in",
        dom_html=(
            '<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'
            '<iframe src="https://evil-mirror.example/checkout/pay"></iframe>'
        ),
    )
    p09_neg = analyze_payment(
        site_url="https://f.example.in",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
    )
    assert "P09" in p09_pos.red_flags_triggered and "P10" in p09_pos.red_flags_triggered
    assert "P09" not in p09_neg.red_flags_triggered and "P10" not in p09_neg.red_flags_triggered

    # P11: crypto-only vs mixed crypto + UPI
    p11_pos = analyze_payment(
        site_url="https://g.example.in",
        visible_text="Pay only in ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    )
    p11_neg = analyze_payment(
        site_url="https://g.example.in",
        visible_text="Pay via UPI shop@okicici or ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    )
    assert "P11" in p11_pos.red_flags_triggered
    assert "P11" not in p11_neg.red_flags_triggered

    # P12: gift-card payment demand vs benign promo
    p12_pos = analyze_payment(
        site_url="https://h.example.in",
        visible_text="Send Amazon Pay gift card claim code to pay fee.",
    )
    p12_neg = analyze_payment(
        site_url="https://h.example.in",
        visible_text="Get a free gift card with your annual subscription!",
    )
    assert "P12" in p12_pos.red_flags_triggered
    assert "P12" not in p12_neg.red_flags_triggered

    # P14: business-inconsistent method (govt portal demanding personal UPI/crypto) vs expected
    p14_pos = await acts.run_payment_analysis(
        inp,
        CaptureOutcome(
            True, "https://i.example.in", 200, visible_text="Pay govt fee via USDT crypto"
        ),
        claimed_entity="PM Yojana",
        claimed_category="govt_scheme_impersonation",
    )
    p14_neg = await acts.run_payment_analysis(
        inp,
        CaptureOutcome(
            True,
            "https://i.example.in",
            200,
            dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        ),
        claimed_entity="PM Yojana",
        claimed_category="govt_scheme_impersonation",
    )
    assert "P14" in p14_pos.red_flags
    assert "P14" not in p14_neg.red_flags

    # P15: repeated ID changes across observations vs reordered identical set
    p15_pos = await acts.run_payment_analysis(
        inp,
        CaptureOutcome(True, "https://j.example.in", 200, visible_text="Pay newmule@ybl"),
        historical_payment_observations=[["oldmule@okicici"]],
    )
    p15_neg = await acts.run_payment_analysis(
        inp,
        CaptureOutcome(True, "https://j.example.in", 200, visible_text="Pay b@ybl and a@okicici"),
        historical_payment_observations=[["a@okicici", "b@ybl"]],
    )
    assert "P15" in p15_pos.red_flags
    assert "P15" not in p15_neg.red_flags

    # P16: raw embedded VPA/bank without recognized gateway vs recognized gateway interface
    p16_pos = analyze_payment(
        site_url="https://k.example.in",
        visible_text="Transfer directly to mule@okicici",
    )
    p16_neg = analyze_payment(
        site_url="https://k.example.in",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        visible_text="Secure checkout powered by Razorpay.",
    )
    assert "P16" in p16_pos.red_flags_triggered
    assert "P16" not in p16_neg.red_flags_triggered

    # The configured applicability gates must agree with the passive analyzer.
    pairs = {
        "P01": (p01_pos, p01_neg), "P02": (p02_pos, p02_neg),
        "P03": (out_p03_pos, out_p03_neg), "P04": (out_p03_pos, out_p03_neg),
        "P05": (p05_pos, p05_neg), "P06": (p06_pos, p06_neg),
        "P07": (p07_pos, p09_neg), "P08": (p08_pos, unsourced),
        "P09": (p09_pos, p09_neg), "P10": (p09_pos, p09_neg),
        "P11": (p11_pos, p11_neg), "P12": (p12_pos, p12_neg),
        "P13": (p01_pos, p01_neg), "P14": (p14_pos, p14_neg),
        "P15": (p15_pos, p15_neg), "P16": (p16_pos, p16_neg),
    }
    engine = RiskScoringEngine(load_ruleset())
    for rule, pair in pairs.items():
        for expected, sample in zip((True, False), pair, strict=True):
            context = {"payment": sample.scoring_context, "content": {
                "claimed_entity_known": rule in ("P03", "P04"), "category_known": rule == "P14",
            }}
            assessment = engine.score(context)
            flag = next(f for f in assessment.payment.flags if f.id == rule)
            assert flag.triggered is expected, (rule, expected, flag)
            if expected:
                assert flag.applicable and flag.explanation.strip()

    # PA-02 oracle check: P01 (w=3, triggered) + P02 (w=2, untriggered) -> 60%, count=1, High
    oracle_yaml = """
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
    explain: "Anonymous transfer."
  - id: P02
    group: payment
    title: "Payment directed to a personal/individual bank account"
    applicable: "payment.info_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 2
    explain: "Personal bank account."
"""
    eng = RiskScoringEngine(parse_ruleset_yaml(oracle_yaml))
    scored = eng.score(
        {
            "payment": {
                "info_found": True,
                "anonymous_transfer": True,
                "personal_bank_account": False,
            }
        }
    )
    assert scored.payment.percentage == 60.0
    assert scored.payment.raw_percentage == 50.0
    assert scored.payment.triggered_count == 1
    assert scored.payment.applicable_count == 2
    assert scored.final_level == RiskLevel.HIGH
    assert [f.id for f in scored.payment.flags if f.triggered] == ["P01"]
    empty_scored = eng.score({"payment": {"info_found": False}})
    assert empty_scored.payment.insufficient_evidence is True
    assert empty_scored.final_level == RiskLevel.UNKNOWN


@pytest.mark.parametrize(
    ("mode", "text_value", "html"),
    [
        ("upi", "Pay via UPI", ""),
        ("bank_transfer", "Bank account transfer", ""),
        *[("imps_neft_rtgs", rail, "") for rail in ("IMPS", "NEFT", "RTGS")],
        ("card", "Debit card", ""),
        ("card", "Credit card", ""),
        ("net_banking", "Net banking", ""),
        ("gateway", "", '<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'),
        ("wallets", "Digital wallet", ""),
        ("crypto", "Cryptocurrency", ""),
        ("crypto", "Virtual digital assets", ""),
        ("gift_cards", "Pay by gift card", ""),
        ("gift_cards", "Pay with vouchers", ""),
        ("payment_links", "Pay at https://checkout.example.in/pay/fixture", ""),
        ("qr", "Scan QR code to pay", ""),
        ("international", "International wire transfer", ""),
        ("other", "Pay now", ""),
    ],
)
def test_payment_mode_families(mode: str, text_value: str, html: str) -> None:
    result = analyze_payment(
        site_url="https://fixture.invalid", visible_text=text_value, dom_html=html
    )
    assert mode in result.modes
    assert result.scoring_context["info_found"]


def test_payment_mode_unavailable() -> None:
    result = analyze_payment(site_url="https://fixture.invalid", visible_text="Opening hours")
    assert not result.modes and not result.red_flags_triggered
    assert not result.scoring_context["info_found"]


# ---------------------------------------------------------------------------
# Live disposable PostgreSQL + OPA integration test
# ---------------------------------------------------------------------------


class _StaticJWKS(JWKSCache):
    def __init__(self, pub: rsa.RSAPublicKey) -> None:
        super().__init__("http://unused.invalid/jwks")
        self._pub = pub

    async def get_signing_key(self, kid: str | None) -> rsa.RSAPublicKey:
        return self._pub


def _tok(
    priv: rsa.RSAPrivateKey,
    *,
    sub: str,
    role: str,
    unit: str = "cyber-chennai",
    district: str = "chennai",
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": sub,
            "preferred_username": sub,
            "iss": get_settings().oidc_issuer,
            "aud": get_settings().oidc_audience,
            "iat": now,
            "auth_time": now,
            "exp": now + 600,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": district,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "p13-kid"},
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
async def test_phase13_live_en01_ti01_c08_source_age_connectors_and_11_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live DB + OPA: C07/C08 source binding, C09=30d, connector API guard & 11 payment fields."""
    if os.environ.get("TRACE_RUN_INTEGRATION_TESTS") != "1":
        pytest.skip("Set TRACE_RUN_INTEGRATION_TESTS=1 against disposable stack")

    monkeypatch.setenv("TRACE_FROZEN_CLOCK_UTC", "2027-01-01T10:00:00Z")
    cfg_file = tmp_path / "connectors.json"
    monkeypatch.setenv("TRACE_CONNECTORS_CONFIG_PATH", str(cfg_file))
    monkeypatch.delenv("TRACE_ENABLE_MOCK_CONNECTORS", raising=False)

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKS(rsa_priv.public_key())
    eng = create_async_engine(get_settings().database_url, pool_pre_ping=True)
    sm = async_sessionmaker(eng, expire_on_commit=False)

    tag = uuid4().hex[:8]
    ind_pos = uuid4()
    ind_empty = uuid4()
    cap_pos = uuid4()
    ass_pos = uuid4()
    positive_states = {
        uuid4(): state for state in ("confirmed_blacklisted", "reported", "suspected")
    }
    created_ids = [ind_pos, ind_empty, *positive_states]
    cfg_tok = _tok(
        rsa_priv, sub=f"p13-cfg-{tag}", role="config_admin", unit="hq", district="statewide"
    )
    ana_tok = _tok(rsa_priv, sub=f"p13-ana-{tag}", role="analyst")
    cfg_h = {"Authorization": f"Bearer {cfg_tok}"}
    ana_h = {"Authorization": f"Bearer {ana_tok}"}

    try:
        async with sm() as sess:
            sess.add_all(
                [
                    Indicator(
                        id=ind_pos,
                        indicator_type="url",
                        canonical_value=f"http://p13-syn1-{tag}.example.in/job",
                        registry_status="new",
                        blacklist_status="not_found",
                        unit="cyber-chennai",
                        district="chennai",
                    ),
                    Indicator(
                        id=ind_empty,
                        indicator_type="url",
                        canonical_value=f"http://p13-empty-{tag}.example.in/offer",
                        registry_status="new",
                        blacklist_status="unknown",
                        unit="cyber-chennai",
                        district="chennai",
                    ),
                ]
            )
            for iid, state in positive_states.items():
                sess.add(
                    Indicator(
                        id=iid,
                        indicator_type="domain",
                        canonical_value=f"{iid}.test",
                        blacklist_status=state,
                        unit="cyber-chennai",
                        district="chennai",
                    )
                )
            await sess.flush()
            for iid, state in positive_states.items():
                sess.add(
                    Observation(
                        indicator_id=iid,
                        source="fixture:classification",
                        observation_type="threat_intel",
                        payload={"blacklist_state": state, "source": f"Fixture {state}"},
                    )
                )
            sess.add(
                Capture(
                    id=cap_pos,
                    indicator_id=ind_pos,
                    job_id=uuid4(),
                    target_url=f"http://p13-syn1-{tag}.example.in/job",
                    final_url=f"http://p13-syn1-{tag}.example.in/job-info",
                    http_status=200,
                    captured_at=datetime(2027, 1, 1, 10, 0, tzinfo=UTC),
                )
            )
            await sess.flush()
            # Older observation matches not_found ("Fixture intelligence feed");
            # newer observation is confirmed_blacklisted from "other_feed" — C08 MUST match C07!
            sess.add_all(
                [
                    Observation(
                        indicator_id=ind_pos,
                        source="ti:mock_blacklist",
                        observation_type="threat_intel",
                        observed_at=datetime(2027, 1, 1, 9, 0, tzinfo=UTC),
                        payload={
                            "source": "Fixture intelligence feed",
                            "blacklist_state": "not_found",
                            "matched": False,
                        },
                    ),
                    Observation(
                        indicator_id=ind_pos,
                        source="ti:other_feed",
                        observation_type="threat_intel",
                        observed_at=datetime(2027, 1, 1, 9, 55, tzinfo=UTC),
                        payload={
                            "source": "other_feed",
                            "blacklist_state": "confirmed_blacklisted",
                            "matched": True,
                        },
                    ),
                    Observation(
                        indicator_id=ind_pos,
                        source="ti:mock_domain_intel",
                        observation_type="domain_intel",
                        observed_at=datetime(2027, 1, 1, 9, 0, tzinfo=UTC),
                        payload={
                            "details": {
                                "created_at": "2026-12-02T10:00:00Z",
                                "registrar": "Fixture Registrar Pvt Ltd",
                                "hosting_provider": "Fixture Host",
                                "hosting_asn": "AS64512",
                                "ips": ["192.0.2.10"],
                                "nameservers": ["ns1.trace-fixture.test"],
                                "mx_records": ["mail.trace-fixture.test"],
                                "tls": {"issuer": "Lab CA", "not_after": "2027-05-01T00:00:00Z"},
                            }
                        },
                    ),
                    Observation(
                        indicator_id=ind_pos,
                        source="fixture:archive",
                        observation_type="historical_dns",
                        observed_at=datetime(2027, 1, 1, 9, 59, tzinfo=UTC),
                        payload={
                            "historical_ips": ["192.0.2.99"],
                            "ips": ["192.0.2.99"],
                            "hosting_asn": "AS64513",
                            "registrar": "Archived registrar",
                            "tls": {"issuer": "Old CA"},
                        },
                    ),
                    Assessment(
                        id=ass_pos,
                        indicator_id=ind_pos,
                        capture_id=cap_pos,
                        fraud_category="job_recruitment_scam",
                        risk_score=60.0,
                        verification_status="pending",
                        unit="cyber-chennai",
                        district="chennai",
                        created_at=datetime(2027, 1, 1, 10, 0, tzinfo=UTC),
                        rationale={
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
                                        "description": "Anonymous fund transfer mechanism",
                                        "weight": 3,
                                        "applicable": True,
                                        "triggered": True,
                                    },
                                    {
                                        "id": "P02",
                                        "group": "payment",
                                        "description": "Personal bank account",
                                        "weight": 2,
                                        "applicable": True,
                                        "triggered": False,
                                    },
                                ],
                            },
                            "input_snapshot": {
                                "domain": {"created_at": "2026-12-02T10:00:00Z"},
                                "payment": {
                                    "info_found": True,
                                    "modes": ["upi"],
                                    "vpas": ["mule@okicici"],
                                    "gateways": [],
                                    "gateway_domain": None,
                                    "beneficiary_information": "Not Visible",
                                    "anonymous_transfer": False,
                                    "gateway_unauthorised_status": "Requires Verification",
                                },
                            },
                            "capture_id": str(cap_pos),
                        },
                    ),
                ]
            )
            await sess.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Config Console rejects mock activation when TRACE_ENABLE_MOCK_CONNECTORS is unset
            bad_cfg = await client.put(
                "/v1/config/connectors",
                headers=cfg_h,
                json={
                    "version_tag": f"p13-bad-{tag}",
                    "payload": {
                        "connectors": [
                            {"name": "mock_blacklist", "enabled": True, "feed_tier": "mock"}
                        ]
                    },
                },
            )
            assert bad_cfg.status_code == 422

            # Operational connector update writes runtime config file for worker-enclave pickup
            ok_cfg = await client.put(
                "/v1/config/connectors",
                headers=cfg_h,
                json={
                    "version_tag": f"p13-ok-{tag}",
                    "payload": {
                        "connectors": [
                            {"name": "internal_ccw", "enabled": True, "feed_tier": "operational"},
                            {
                                "name": "abusech_urlhaus",
                                "enabled": False,
                                "feed_tier": "operational",
                            },
                        ]
                    },
                },
            )
            assert ok_cfg.status_code == 200, ok_cfg.text
            written_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            assert written_cfg["enabled"]["internal_ccw"] is True

            # Detail API checks: C07/C08 exact observation match, C09=30d, all 11 payment fields
            rec = (await client.get(f"/v1/indicators/{ind_pos}", headers=ana_h)).json()
            assert rec["blacklist_status"] == "not_found"
            assert rec["blacklist_source"] == "Fixture intelligence feed"
            assert rec["domain_age_days"] == 30
            assert rec["registrar"] == "Fixture Registrar Pvt Ltd"
            assert rec["hosting_ips"] == ["192.0.2.10"]
            assert rec["historical_dns_ip"] == ["192.0.2.99"]
            assert rec["hosting_provider"] == "Fixture Host"
            assert rec["hosting_asn"] == "AS64512"
            assert rec["nameservers"] == ["ns1.trace-fixture.test"]
            assert rec["mx_records"] == ["mail.trace-fixture.test"]
            assert rec["tls_issuer"] == "Lab CA"
            assert rec["tls_valid_until"] == "2027-05-01T00:00:00Z"
            assert rec["domain_intel_timestamp"] == "2027-01-01T09:00:00Z"
            assert rec["domain_intel_sources"] == ["ti:mock_domain_intel"]
            assert rec["payment_modes"] == ["upi"]
            assert rec["payment_gateway"] == "Not Identified"
            assert rec["gateway_domain"] is None
            assert rec["beneficiary_information"] == "Not Visible"
            assert rec["anonymous_transfer"] is False
            assert rec["suspicious_payment_indicator"] == "Yes"
            assert rec["illegal_unauthorised_gateway"] == "Requires Verification"
            assert rec["payment_red_flag_count"] == 1
            assert rec["payment_risk_percentage"] == 60.0
            exp0 = rec["payment_red_flag_explanations"][0]
            assert exp0["id"] == "P01"
            assert "Anonymous fund transfer" in exp0["description"]
            assert rec["human_verification_status"] == "pending"

            # Evidence-free SYN-002 stays Unknown / None
            rec_empty = (await client.get(f"/v1/indicators/{ind_empty}", headers=ana_h)).json()
            assert rec_empty["domain_age_days"] is None
            assert rec_empty["blacklist_source"] is None
            assert rec_empty["payment_risk_percentage"] is None
            assert rec_empty["suspicious_payment_indicator"] == "Unknown"
            assert rec_empty["risk_level"] == "unknown"

            # CSV export matches detail API identically
            csv_resp = await client.get("/v1/exports?format=csv", headers=ana_h)
            assert csv_resp.status_code == 200
            csv_rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
            pos_csv = next(r for r in csv_rows if r["indicator_id"] == str(ind_pos))
            empty_csv = next(r for r in csv_rows if r["indicator_id"] == str(ind_empty))
            assert pos_csv["domain_age_days"] == "30"
            assert pos_csv["blacklist_source"] == "Fixture intelligence feed"
            assert pos_csv["payment_red_flag_count"] == "1"
            assert pos_csv["hosting_ips"] == "192.0.2.10"
            assert pos_csv["hosting_asn"] == "AS64512"
            assert float(pos_csv["payment_risk_percentage"]) == 60.0
            assert "P01: Anonymous fund transfer" in pos_csv["payment_red_flag_explanations"]
            assert empty_csv["payment_risk_percentage"] == ""
            assert empty_csv["blacklist_source"] == ""

            # XLSX export matches detail API & CSV identically
            xlsx_resp = await client.get("/v1/exports?format=xlsx", headers=ana_h)
            assert xlsx_resp.status_code == 200
            wb = openpyxl.load_workbook(io.BytesIO(xlsx_resp.content))
            ws = wb.active
            assert ws is not None
            hdrs = [cell.value for cell in ws[1]]
            xlsx_rows = [
                dict(zip(hdrs, row, strict=True))
                for row in ws.iter_rows(min_row=2, values_only=True)
            ]
            pos_xlsx = next(r for r in xlsx_rows if r["indicator_id"] == str(ind_pos))
            # B(h) requires the same eleven values in both export formats.
            for exported in (pos_csv, pos_xlsx):
                assert exported["payment_modes"] == "upi"
                assert exported["payment_gateway"] == rec["payment_gateway"]
                assert exported["gateway_domain"] in (None, "")
                assert exported["beneficiary_information"] == rec["beneficiary_information"]
                assert str(exported["anonymous_transfer"]).lower() == "false"
                assert exported["suspicious_payment_indicator"] == "Yes"
                assert exported["illegal_unauthorised_gateway"] == "Requires Verification"
                assert int(exported["payment_red_flag_count"]) == 1
                assert float(exported["payment_risk_percentage"]) == 60.0
                assert "P01: Anonymous fund transfer" in exported["payment_red_flag_explanations"]
                assert exported["human_verification_status"] == "pending"
            empty_xlsx = next(r for r in xlsx_rows if r["indicator_id"] == str(ind_empty))
            assert empty_xlsx["payment_risk_percentage"] is None
            assert empty_xlsx["suspicious_payment_indicator"] == "Unknown"
            for iid, state in {
                **positive_states,
                ind_pos: "not_found",
                ind_empty: "unknown",
            }.items():
                detail = await client.get(f"/v1/indicators/{iid}", headers=ana_h)
                assert detail.status_code == 200
                expected_source = {"unknown": None, "not_found": "Fixture intelligence feed"}.get(
                    state, f"Fixture {state}"
                )
                for record in (
                    detail.json(),
                    next(r for r in csv_rows if r["indicator_id"] == str(iid)),
                    next(r for r in xlsx_rows if r["indicator_id"] == str(iid)),
                ):
                    assert record["blacklist_status"] == state
                    assert (record["blacklist_source"] or None) == expected_source
            assert str(pos_xlsx["domain_age_days"]) == "30"
            assert pos_xlsx["hosting_ips"] == "192.0.2.10"
            assert pos_xlsx["hosting_asn"] == "AS64512"
            assert pos_xlsx["blacklist_source"] == "Fixture intelligence feed"
            assert str(pos_xlsx["payment_red_flag_count"]) == "1"
            assert "P01: Anonymous fund transfer" in str(pos_xlsx["payment_red_flag_explanations"])
    finally:
        app.dependency_overrides.clear()
        async with sm() as sess:
            await sess.execute(
                text(
                    "DELETE FROM config_version "
                    "WHERE config_type = 'connectors' AND version_tag LIKE :pat"
                ),
                {"pat": f"p13-%-{tag}"},
            )
            await sess.execute(
                text("DELETE FROM indicator WHERE id = ANY(:ids)"),
                {"ids": created_ids},
            )
            await sess.commit()
        await eng.dispose()
