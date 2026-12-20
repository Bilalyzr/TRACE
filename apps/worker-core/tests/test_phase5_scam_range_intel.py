"""Phase 5 Verification Gate: Payment Intel + Content/Kit + Scoring on Scam Range #1-#9 & #14."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime

import pytest
from scam_range.assets import (
    generate_bank_ocr_png,
    generate_cluster_favicon_png,
    generate_upi_qr_png,
)
from scam_range.pages import (
    CLUSTER_MERCHANT_ID,
    CLUSTER_VPA,
    UPI_QR_URI,
    render_site_01_investment,
    render_site_02_recruitment,
    render_site_03_instant_loan,
    render_site_04_customer_care,
    render_site_05_govt_scheme,
    render_site_06_upi_qr,
    render_site_07_bank_image_ocr,
    render_site_08_gift_cards,
    render_site_09_crypto_only,
    render_site_14_cluster,
)
from trace_worker_core.content import KnownFraudKitRecord, analyze_content_and_kit
from trace_worker_core.payment import analyze_payment

from trace_domain import IndicatorType
from trace_scoring import RiskLevel, RiskScoringEngine


@pytest.mark.asyncio
async def test_scam_range_01_through_09_payment_content_and_scoring() -> None:
    engine = RiskScoringEngine()
    ref_ts = datetime(2026, 12, 20, tzinfo=UTC)

    # Site #1: Investment -> unrealistic 300% returns + VPA quantumvip88@okaxis + promotion
    html_01 = render_site_01_investment()
    url_01 = "http://scam-range:8099/sites/01-investment"
    pay_01 = analyze_payment(site_url=url_01, dom_html=html_01)
    cnt_01 = await analyze_content_and_kit(site_url=url_01, dom_html=html_01)
    assert any(v.vpa == "quantumvip88@okaxis" and v.psp_app == "Google Pay" for v in pay_01.vpas)
    assert any(p.canonical_value == "quantumvip88@okaxis" for p in pay_01.promotions)
    assert "C03" in cnt_01.red_flags_triggered

    # Site #2: Recruitment fee + hrverify.jobs@ybl
    html_02 = render_site_02_recruitment()
    pay_02 = analyze_payment(
        site_url="http://scam-range:8099/sites/02-recruitment", dom_html=html_02
    )
    assert any(v.vpa == "hrverify.jobs@ybl" and v.psp_app == "PhonePe" for v in pay_02.vpas)

    # Site #3: Instant loan requesting Aadhaar/PAN/OTP (C05)
    html_03 = render_site_03_instant_loan()
    cnt_03 = await analyze_content_and_kit(
        site_url="http://scam-range:8099/sites/03-instant-loan",
        dom_html=html_03,
        page_flags={"has_aadhaar_field": True, "has_pan_field": True, "has_otp_field": True},
    )
    assert "C05" in cnt_03.red_flags_triggered

    # Site #4: Fake customer care impersonating SBI YONO (C02, C06, C08)
    html_04 = render_site_04_customer_care()
    cnt_04 = await analyze_content_and_kit(
        site_url="http://scam-range:8099/sites/04-customer-care", dom_html=html_04
    )
    assert {"C02", "C06", "C08"}.issubset(set(cnt_04.red_flags_triggered))

    # Site #5: Fake Government Scheme + payment -> OVR_GOVT_FINANCIAL_PAYMENT forces >= High
    html_05 = render_site_05_govt_scheme()
    cnt_05 = await analyze_content_and_kit(
        site_url="http://scam-range:8099/sites/05-govt-scheme", dom_html=html_05
    )
    pay_05 = analyze_payment(
        site_url="http://scam-range:8099/sites/05-govt-scheme",
        dom_html=html_05,
        claimed_entity=cnt_05.claims.claimed_entity,
        claimed_category="govt_scheme_impersonation",
    )
    # Force a payment flag + C02 fake govt identity override
    score_05 = engine.score(
        {
            "payment": {**pay_05.scoring_context, "info_found": True, "anonymous_transfer": True},
            "content": cnt_05.scoring_context,
        },
        reference_time=ref_ts,
    )
    assert "C02" in {f.id for f in score_05.overall.flags if f.triggered}
    assert "OVR_GOVT_FINANCIAL_PAYMENT" in score_05.overrides_applied
    assert score_05.final_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    # Site #6: Embedded UPI QR PNG decoding -> zxing-cpp decodes upi://pay + personal payee
    html_06 = render_site_06_upi_qr()
    qr_png = generate_upi_qr_png(UPI_QR_URI)
    pay_06 = analyze_payment(
        site_url="http://scam-range:8099/sites/06-upi-qr",
        dom_html=html_06,
        images=[qr_png],
        claimed_entity="Express Merchant Verification Portal Ltd",
    )
    assert len(pay_06.upi_qrs) == 1
    assert pay_06.upi_qrs[0].pa == "ramesh.kumar99@okicici"
    assert pay_06.upi_qrs[0].pn == "Ramesh Kumar"
    assert pay_06.upi_qrs[0].am == "2500"
    assert "P13" in pay_06.red_flags_triggered

    # Site #7: English + Tamil OCR PNG -> Tesseract runs when binary installed (e.g. Docker)
    html_07 = render_site_07_bank_image_ocr()
    bank_png = generate_bank_ocr_png()
    pay_07 = analyze_payment(
        site_url="http://scam-range:8099/sites/07-bank-image-ocr",
        dom_html=html_07,
        images=[bank_png],
        claimed_entity="Priority Settlement Corp Ltd",
    )
    if shutil.which("tesseract"):
        assert "30981234567890" in pay_07.bank_accounts
        assert any(d.ifsc == "SBIN0001234" and d.valid for d in pay_07.ifsc_details)
        assert "P02" in pay_07.red_flags_triggered
        assert "P16" in pay_07.red_flags_triggered

    # Site #8: Gift Cards -> P12 triggered
    html_08 = render_site_08_gift_cards()
    pay_08 = analyze_payment(
        site_url="http://scam-range:8099/sites/08-gift-cards", dom_html=html_08
    )
    assert "gift_cards" in pay_08.modes
    assert "P12" in pay_08.red_flags_triggered
    score_08 = engine.score({"payment": pay_08.scoring_context}, reference_time=ref_ts)
    assert any(f.id == "P12" and f.triggered for f in score_08.payment.flags)

    # Site #9: Crypto-only -> P11 triggered + BTC/ETH/TRC20 extracted
    html_09 = render_site_09_crypto_only()
    pay_09 = analyze_payment(
        site_url="http://scam-range:8099/sites/09-crypto-only", dom_html=html_09
    )
    assert "crypto" in pay_09.modes
    assert "P11" in pay_09.red_flags_triggered
    assert len(pay_09.crypto_addresses) == 3
    assert any(p.indicator_type == IndicatorType.CRYPTO_ADDRESS for p in pay_09.promotions)


@pytest.mark.asyncio
async def test_p15_payment_rotation_gateway_and_kit_clustering() -> None:
    # Historical P15 check across >=2 observation snapshots
    html_new = render_site_01_investment()
    pay_rot = analyze_payment(
        site_url="http://scam-range:8099/sites/01-investment",
        dom_html=html_new,
        historical_payment_observations=[{"oldmule1@oksbi"}],
    )
    assert "P15" in pay_rot.red_flags_triggered

    # Site #14 gateway merchant ID + shared checkout JS + kit similarity
    shared_js = (
        f"window.TRACE_CHECKOUT = {{ merchantId: '{CLUSTER_MERCHANT_ID}', vpa: '{CLUSTER_VPA}' }};"
    )
    html_a = render_site_14_cluster("cluster-a", "Apex Wealth Club", "Double capital in 14 days.")
    html_b = render_site_14_cluster("cluster-b", "Apex Trading Pro", "Double capital in 14 days.")
    fav = generate_cluster_favicon_png()

    pay_a = analyze_payment(
        site_url="http://cluster-a.invalid/",
        dom_html=html_a,
        js_texts=[shared_js],
        har_entries=[{"request": {"url": "http://cdn-pay.invalid/shared-checkout-v2.js"}}],
    )
    assert CLUSTER_MERCHANT_ID in pay_a.gateway_fingerprint.merchant_ids
    assert "P07" in pay_a.red_flags_triggered

    cnt_a = await analyze_content_and_kit(
        site_url="http://cluster-a.invalid/",
        dom_html=html_a,
        favicon_bytes=fav,
        js_blobs=[shared_js.encode("utf-8")],
    )
    known = [
        KnownFraudKitRecord(
            indicator_id="ind-a",
            domain="cluster-a.invalid",
            fingerprint=cnt_a.fingerprint,
            evidence_ids=("evd-a",),
        )
    ]
    cnt_b = await analyze_content_and_kit(
        site_url="http://cluster-b.invalid/",
        dom_html=html_b,
        favicon_bytes=fav,
        js_blobs=[shared_js.encode("utf-8")],
        known_fraud_sites=known,
        similarity_threshold=0.72,
    )
    assert len(cnt_b.similar_sites) == 1
    assert cnt_b.similar_sites[0].similarity_score >= 0.72
    assert "favicon_mmh3" in cnt_b.similar_sites[0].matched_signals
    assert "js_bundle_sha256" in cnt_b.similar_sites[0].matched_signals
    assert "C11" in cnt_b.red_flags_triggered
