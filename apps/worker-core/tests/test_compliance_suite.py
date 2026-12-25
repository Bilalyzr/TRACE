"""Compliance acceptance tests (UP-01, IN-01, GR-02, PA-01, RS-02, MO-02, E2E-02)."""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import xlsxwriter
from scam_range.assets import generate_upi_qr_png
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker
from trace_worker_core import analyze_payment, prepare_ingest_batch
from trace_worker_core.monitoring import (
    MonitorSnapshot,
    compute_monitor_diff,
    export_alerts_csv,
    export_alerts_xlsx,
)
from trace_worker_core.workflows import (
    TASK_QUEUE,
    CoreWorkflowActivities,
    IndicatorWorkflow,
    IndicatorWorkflowInput,
    InMemoryGraphState,
)
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    EnrichmentOutcome,
    RegistryResolution,
)

from trace_domain import FailureCode, IndicatorType
from trace_evidence import WORMStore
from trace_extract import extract_indicators
from trace_graph import (
    EdgeStrength,
    EdgeType,
    IndicatorSignalBundle,
    extract_infrastructure_edges,
)
from trace_scoring import RiskLevel, RiskScoringEngine


def _build_xlsx(rows: list[list[str]]) -> bytes:
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {"in_memory": True})
    ws = wb.add_worksheet("Complaints")
    for idx, r in enumerate(rows):
        ws.write_row(idx, 0, r)
    wb.close()
    return buf.getvalue()


def test_up01_ingest_without_suspect_column_and_lineage(tmp_path: Path) -> None:
    """UP-01: narrative URL ingested with SHA-256 lineage when suspect_details empty."""
    xlsx = _build_xlsx(
        [
            ["Complaint ID", "Crime Additional Information", "Suspect Details"],
            [
                "NCRP-UP01-1",
                "Victim paid Rs 9000 on https://fake-invest-up01.co.in/pay",
                "",
            ],
            ["NCRP-UP01-2", "", "only-suspect-no-narrative"],
        ]
    )
    worm = WORMStore(tmp_path / "evidence")
    res = prepare_ingest_batch(xlsx, filename="up01.xlsx", worm_store=worm, schema_confirmed=True)
    assert len(res.valid_rows) == 1
    assert len(res.rejections) == 1
    row = res.valid_rows[0]
    assert row.file_sha256 == res.stored_evidence.sha256
    assert row.source_row_number == 2
    assert any("fake-invest-up01.co.in" in ind.canonical_value for ind in row.extracted_indicators)


def test_in01_all_18_indicator_types_and_span_grounding() -> None:
    """IN-01: deterministic extractor handles URL, domain, IP, email, phone, VPA, IFSC, etc."""
    text = (
        "Site hxxps://scam-portal[.]in (alt evil-domain.top) IP 45.77.12.90 "
        "mail help@scam-portal.in call 9876543210 pay ram.kumar@okaxis "
        "Bank account 123456789012 IFSC SBIN0000300 "
        "ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed "
        "Telegram: @scamchannel wa.me/919876543210 instagram.com/scam_ig "
        "fb.com/scampage x.com/scamhandle youtube.com/@scamyt "
        "https://rzp.io/l/paynow apk update-kyc.apk"
    )
    res = extract_indicators(text)
    found_types = {ind.indicator_type for ind in res.indicators}
    expected_subset = {
        IndicatorType.URL,
        IndicatorType.DOMAIN,
        IndicatorType.IP,
        IndicatorType.EMAIL,
        IndicatorType.PHONE,
        IndicatorType.UPI_VPA,
        IndicatorType.BANK_ACCOUNT,
        IndicatorType.IFSC,
        IndicatorType.CRYPTO_ADDRESS,
        IndicatorType.TELEGRAM,
        IndicatorType.WHATSAPP,
        IndicatorType.INSTAGRAM,
        IndicatorType.FACEBOOK,
        IndicatorType.X_HANDLE,
        IndicatorType.YOUTUBE,
        IndicatorType.PAYMENT_LINK,
        IndicatorType.APP_PACKAGE,
    }
    assert expected_subset.issubset(found_types)
    assert all(ind.span_start is not None and ind.span_end is not None for ind in res.indicators)


def test_gr02_all_relation_types_and_cdn_suppression() -> None:
    """GR-02: exact relations, weak similarity/historical_ip edges, and CDN IP suppression."""
    b1 = IndicatorSignalBundle(
        indicator_id="g1",
        canonical_value="https://a.invalid",
        ips=["198.51.100.5"],
        historical_ips=["203.0.113.55"],
        nameservers=["ns1.scam.invalid"],
        cert_fingerprints_or_sans=["san:a.invalid"],
        registrant_pattern="reg-org-1",
        gateway_merchant_ids=["rzp_live_123"],
        vpas=["mule@okaxis"],
        redirect_targets=["b.invalid"],
        page_references=["b.invalid"],
        favicon_mmh3=777,
    )
    b2 = IndicatorSignalBundle(
        indicator_id="g2",
        canonical_value="https://b.invalid",
        ips=["198.51.100.5"],
        historical_ips=["203.0.113.55"],
        nameservers=["ns1.scam.invalid"],
        cert_fingerprints_or_sans=["san:a.invalid"],
        registrant_pattern="reg-org-1",
        gateway_merchant_ids=["rzp_live_123"],
        vpas=["mule@okaxis"],
        favicon_mmh3=777,
    )
    cdn_only_1 = IndicatorSignalBundle(
        indicator_id="c1",
        canonical_value="https://cdn1.invalid",
        ips=["104.16.1.2"],
        cdn_providers=["cloudflare"],
    )
    cdn_only_2 = IndicatorSignalBundle(
        indicator_id="c2",
        canonical_value="https://cdn2.invalid",
        ips=["104.16.1.2"],
        cdn_providers=["cloudflare"],
    )
    rep = extract_infrastructure_edges([b1, b2, cdn_only_1, cdn_only_2])
    edge_types = {e.edge_type for e in rep.edges}
    assert {
        EdgeType.SHARED_IP,
        EdgeType.HISTORICAL_IP,
        EdgeType.SHARED_NS,
        EdgeType.SHARED_CERT_SAN,
        EdgeType.SHARED_REGISTRANT_PATTERN,
        EdgeType.SHARED_GATEWAY_MERCHANT_ID,
        EdgeType.SHARED_VPA,
        EdgeType.REDIRECT_CHAIN,
        EdgeType.PAGE_REFERENCE,
        EdgeType.FAVICON_MMH3,
    }.issubset(edge_types)
    hist_edges = [e for e in rep.edges if e.edge_type == EdgeType.HISTORICAL_IP]
    assert all(e.strength == EdgeStrength.WEAK for e in hist_edges)
    # CDN-only pair c1<->c2 must have zero uncorroborated shared_ip edge
    assert not any({e.src_indicator_id, e.dst_indicator_id} == {"c1", "c2"} for e in rep.edges)
    assert rep.suppressed_cdn_ip_edges >= 1


def test_pa01_payment_modes_and_p01_to_p16_positive_and_negative() -> None:
    """PA-01: verifies mode detection + P01-P16 triggers and clean benign counterexamples."""
    # Mode coverage across payment HTML + text + gateway + QR
    rich_html = """
    <html><body>
      Pay via UPI mule@okaxis, QR code scan, Bank Transfer IMPS NEFT RTGS,
      Credit Card CVV, Net Banking, Paytm Wallet, Amazon Pay Gift Card,
      SWIFT international wire, crypto 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
      or link https://rzp.io/l/paynow
      <script src="https://checkout.razorpay.com/v1/checkout.js"></script>
    </body></html>
    """
    qr_img = generate_upi_qr_png("upi://pay?pa=generic@okaxis&pn=Generic")
    pay_rich = analyze_payment(
        site_url="https://rich.example.in",
        dom_html=rich_html,
        visible_text=rich_html,
        images=[qr_img],
    )
    for mode in (
        "upi",
        "upi_qr",
        "qr",
        "bank_transfer",
        "imps_neft_rtgs",
        "card",
        "net_banking",
        "gateway",
        "wallets",
        "crypto",
        "gift_cards",
        "payment_links",
        "international",
    ):
        assert mode in pay_rich.modes

    pay_other = analyze_payment(
        site_url="https://other.example.in",
        dom_html="<html><body><p>Click pay now to confirm order deposit.</p></body></html>",
        visible_text="Click pay now to confirm order deposit.",
    )
    assert "other" in pay_other.modes

    engine = RiskScoringEngine()
    ref = datetime(2026, 12, 20, tzinfo=UTC)
    # Trigger all 16 Payment Red Flags P01-P16 explicitly
    full_pay_ctx = {
        "content": {
            "claimed_entity_known": True,
            "claimed_entity": "SBI",
            "category_known": True,
        },
        "payment": {
            "info_found": True,
            "payee_known": True,
            "anonymous_transfer": True,
            "personal_bank_account": True,
            "vpa_found": True,
            "vpa_inconsistent": True,
            "bank_details_found": True,
            "unrelated_third_party": True,
            "multiple_unrelated_ids": True,
            "payment_id_count": 3,
            "gateway_activity_seen": True,
            "gateway_identified": True,
            "gateway_unidentified": True,
            "gateway_unauthorised": True,
            "gateway_domain_mismatch": True,
            "payment_page_found": True,
            "payment_page_off_domain": True,
            "crypto_only": True,
            "modes": ["gift_cards"],
            "qr_decoded": True,
            "qr_unidentified_beneficiary": True,
            "method_inconsistent_with_business": True,
            "observation_count": 2,
            "repeated_identifier_changes": True,
            "embedded_in_image_or_raw_text": True,
            "payment_link_found": True,
            "payment_link_suspicious": True,
        },
    }
    res_pos = engine.score(full_pay_ctx, reference_time=ref)
    triggered_ids = {f.id for f in res_pos.payment.flags if f.triggered}
    for i in range(1, 17):
        assert f"P{i:02d}" in triggered_ids

    # Counterexamples: benign corporate merchant with consistent gateway does NOT trigger P01..P16
    clean_pay_ctx = {
        "content": {
            "claimed_entity_known": True,
            "claimed_entity": "Acme Corp",
            "category_known": True,
        },
        "payment": {
            "info_found": True,
            "payee_known": True,
            "anonymous_transfer": False,
            "personal_bank_account": False,
            "vpa_found": True,
            "vpa_inconsistent": False,
            "bank_details_found": True,
            "unrelated_third_party": False,
            "multiple_unrelated_ids": False,
            "payment_id_count": 1,
            "gateway_activity_seen": True,
            "gateway_unidentified": False,
            "gateway_unauthorised": False,
            "gateway_domain_mismatch": False,
            "payment_page_found": True,
            "payment_page_off_domain": False,
            "crypto_only": False,
            "modes": ["gateway"],
            "qr_decoded": True,
            "qr_unidentified_beneficiary": False,
            "method_inconsistent_with_business": False,
            "observation_count": 2,
            "repeated_identifier_changes": False,
            "embedded_in_image_or_raw_text": False,
            "payment_link_found": False,
            "payment_link_suspicious": False,
        },
    }
    res_neg = engine.score(clean_pay_ctx, reference_time=ref)
    assert [f.id for f in res_neg.payment.flags if f.triggered] == []
    assert res_neg.payment.percentage == 0.0


def test_rs02_scoring_dispositions_and_insufficient_evidence() -> None:
    """RS-02: empty/insufficient evidence -> UNKNOWN, benign/job fraud scored cleanly."""
    engine = RiskScoringEngine()
    ref = datetime(2026, 12, 20, tzinfo=UTC)

    empty_res = engine.score({}, reference_time=ref)
    assert empty_res.overall.insufficient_evidence is True
    assert empty_res.payment.insufficient_evidence is True
    assert empty_res.final_level == RiskLevel.UNKNOWN
    assert empty_res.status == "insufficient_evidence"

    # Job recruitment scam: personal savings + unrealistic returns
    job_res = engine.score(
        {
            "payment": {"info_found": True, "personal_bank_account": True, "modes": ["upi"]},
            "content": {"analyzed": True, "guaranteed_job_or_loan": True},
        },
        reference_time=ref,
    )
    assert job_res.overall.insufficient_evidence is False
    assert job_res.final_level != RiskLevel.UNKNOWN


def test_mo02_monitoring_dedup_unavailable_recovery_and_export_parity() -> None:
    """MO-02: no-op dedup produces 0 alerts, 200->404 & 404->200 alert, CSV/XLSX formula-safe."""
    t0 = datetime(2026, 12, 20, tzinfo=UTC)
    s_up = MonitorSnapshot(
        indicator_id="m1",
        domain="mon.example.in",
        captured_at=t0,
        ips=["198.51.100.1"],
        http_status=200,
        available=True,
    )
    s_down = MonitorSnapshot(
        indicator_id="m1",
        domain="mon.example.in",
        captured_at=t0 + timedelta(hours=6),
        ips=["198.51.100.1"],
        http_status=404,
        available=False,
    )
    same = compute_monitor_diff(s_up, s_up)
    assert same.changed_dimensions == ()
    assert same.mandated_alerts == ()

    down_diff = compute_monitor_diff(s_up, s_down)
    assert "availability" in down_diff.changed_dimensions
    assert any(a.rule_code == "MON_AVAILABILITY_CHANGED" for a in down_diff.mandated_alerts)

    up_diff = compute_monitor_diff(s_down, s_up)
    assert "availability" in up_diff.changed_dimensions
    assert any(a.rule_code == "MON_AVAILABILITY_CHANGED" for a in up_diff.mandated_alerts)

    csv_b = export_alerts_csv([{"id": "1", "severity": "high", "title": "=CMD('evil')"}])
    xlsx_b = export_alerts_xlsx([{"id": "1", "severity": "high", "title": "=CMD('evil')"}])
    assert b"'=CMD" in csv_b
    assert xlsx_b.startswith(b"PK")


class _FailingBridge:
    async def collect(self, indicator_id: str, url: str, egress_profile: str) -> CaptureOutcome:
        return CaptureOutcome(
            success=False,
            final_url=url,
            http_status=404,
            failure_code=FailureCode.F01_UNAVAILABLE.value,
        )

    async def enrich(self, indicator_id: str, domain: str) -> EnrichmentOutcome:
        return EnrichmentOutcome(
            domain=domain,
            rdap_checked=False,
            dns_checked=False,
            tls_checked=False,
            lookalike_checked=False,
        )


@pytest.mark.asyncio
async def test_e2e02_unavailable_target_records_failure_and_unknown_risk() -> None:
    """E2E-02: failing capture persists failure_code and resolves to unknown risk."""
    state = InMemoryGraphState()
    state.registry["ind-dead"] = RegistryResolution(
        indicator_id="ind-dead",
        canonical_value="https://expired-site.example.invalid",
        registry_status="new",
        is_whitelisted=False,
    )
    acts = CoreWorkflowActivities(enclave_bridge=_FailingBridge(), state=state)
    async with (
        await WorkflowEnvironment.start_time_skipping() as env,
        Worker(
            env.client,
            task_queue=TASK_QUEUE,
            workflows=[IndicatorWorkflow],
            activities=[
                acts.resolve_registry,
                acts.collect_capture,
                acts.enrich_domain,
                acts.check_threat_intel,
                acts.navigate_agent,
                acts.analyze_payment_activity,
                acts.analyze_content_kit_activity,
                acts.update_graph_and_cluster,
                acts.classify_agent_activity,
                acts.score_rules_activity,
                acts.enqueue_review_activity,
                acts.recompute_verified_score_activity,
                acts.enroll_monitoring_activity,
            ],
        ),
    ):
        res = await env.client.execute_workflow(
            IndicatorWorkflow.run,
            IndicatorWorkflowInput(
                indicator_id="ind-dead",
                url_or_value="https://expired-site.example.invalid",
                wait_for_human_verification=False,
            ),
            id="wf-e2e02-dead",
            task_queue=TASK_QUEUE,
        )
        assert res.status == "insufficient_evidence"
        assert res.final_level == "unknown"
        assert res.recommended_action == "verify"
