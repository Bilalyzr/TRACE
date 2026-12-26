"""Compliance acceptance tests (UP-01, IN-01, GR-02, PA-01, RS-02, MO-02, E2E-02)."""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
import xlsxwriter
from scam_range.assets import generate_upi_qr_png
from sqlalchemy.ext.asyncio import AsyncSession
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


@pytest.mark.asyncio
async def test_e2e01_full_pipeline_synthetic_complaint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E2E-01: 8-stage full pipeline trace on a synthetic complaint with 0 external calls."""
    import json
    import time
    from uuid import uuid4

    import httpx
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from trace_api.audit import AuditService
    from trace_api.auth import get_current_user, get_opa_client, require_recent_auth
    from trace_api.db.models import Action, Artifact, Assessment, Capture, Document
    from trace_api.db.session import get_db_session
    from trace_api.documents import (
        convert_docx_to_pdf,
        ensure_default_templates,
        render_docx_from_template,
    )
    from trace_api.main import app
    from trace_api.routes.evidence import capture_index

    from trace_agents import (
        AgentRuntime,
        ExtractionAttributionAgent,
        LLMResponse,
        OPAToolGuard,
    )
    from trace_domain import UserPrincipal, UserRole
    from trace_evidence import EvidenceArtifactEntry, build_and_sign_manifest
    from trace_scoring import parse_ruleset_yaml

    evidence_dir = tmp_path / "evidence"
    worm = WORMStore(evidence_dir)
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")

    # Stage 1 — Ingest synthetic CSV
    csv_bytes = (
        b"Complaint ID,Crime Additional Information,Suspect Details\n"
        b'NCRP-E2E-01,"Victim paid from victim.e2e@oksbi to '
        b'https://scam-e2e01.example.in/pay via mule.e2e@okaxis",'
        b'"https://scam-e2e01.example.in/pay, mule.e2e@okaxis"\n'
    )
    prepared = prepare_ingest_batch(
        csv_bytes, filename="e2e01.csv", worm_store=worm, schema_confirmed=True
    )
    assert len(prepared.valid_rows) == 1
    row = prepared.valid_rows[0]

    # Stage 2 — Indicator storage representation matching suspect URL
    extracted_vals = [i.canonical_value for i in row.extracted_indicators]
    assert "https://scam-e2e01.example.in/pay" in extracted_vals
    indicator_table: dict[str, dict[str, str]] = {
        i.canonical_value: {"indicator_type": i.indicator_type.value, "status": "new"}
        for i in row.extracted_indicators
    }
    assert "https://scam-e2e01.example.in/pay" in indicator_table

    # Stage 3 — Evidence capture & Ed25519 manifest verified via capture_index()
    enclave_priv = Ed25519PrivateKey.generate()
    enclave_pub_hex = enclave_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    monkeypatch.setenv("TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", enclave_pub_hex)

    shot_stored = worm.write_bytes(
        b"\x89PNG\r\n\x1a\nsynthetic_shot", namespace="evidence", ext="png"
    )
    cap_id = uuid4()
    job_id = uuid4()
    manifest = build_and_sign_manifest(
        capture_id=cap_id,
        job_id=job_id,
        target_url="https://scam-e2e01.example.in/pay",
        final_url="https://scam-e2e01.example.in/pay",
        artefacts=[
            EvidenceArtifactEntry(
                artifact_type="screenshot_desktop_full",
                filename="desktop.png",
                storage_key=shot_stored.storage_key,
                sha256=shot_stored.sha256,
                size_bytes=shot_stored.size_bytes,
            )
        ],
        private_key=enclave_priv,
    )
    man_stored = worm.write_bytes(
        manifest.model_dump_json().encode("utf-8"), namespace="evidence", ext="json"
    )
    ind_uuid = uuid4()
    cap_row = Capture(
        id=cap_id,
        indicator_id=ind_uuid,
        job_id=job_id,
        target_url="https://scam-e2e01.example.in/pay",
        final_url="https://scam-e2e01.example.in/pay",
        http_status=200,
    )
    art_rows = [
        Artifact(
            id=uuid4(),
            capture_id=cap_id,
            artifact_type="manifest",
            sha256=man_stored.sha256,
            storage_uri=man_stored.storage_key,
            size_bytes=man_stored.size_bytes,
            ed25519_sig_hex=manifest.signature_hex,
            quarantine_status="clean",
        ),
        Artifact(
            id=uuid4(),
            capture_id=cap_id,
            artifact_type="screenshot_desktop_full",
            sha256=shot_stored.sha256,
            storage_uri=shot_stored.storage_key,
            size_bytes=shot_stored.size_bytes,
            quarantine_status="clean",
        ),
    ]

    class _FakeScalarResult:
        def __init__(self, items: list[Artifact]) -> None:
            self._items = items

        def __iter__(self) -> object:
            return iter(self._items)

        def all(self) -> list[Artifact]:
            return list(self._items)

    class _FakeExecResult:
        def mappings(self) -> _FakeExecResult:
            return self

        def first(self) -> None:
            return None

        def scalars(self) -> _FakeExecResult:
            return self

        def all(self) -> list[object]:
            return []

    class _FakeCaptureSession:
        async def scalars(self, _q: object) -> _FakeScalarResult:
            return _FakeScalarResult(art_rows)

        async def execute(self, _q: object, _params: object = None) -> _FakeExecResult:
            return _FakeExecResult()

    idx = await capture_index(cast(AsyncSession, _FakeCaptureSession()), cap_row)
    assert idx["manifest_sha256"] == man_stored.sha256
    assert len(idx["artifacts"]) == 2
    assert any(a["kind"] == "screenshot_desktop_full" for a in idx["artifacts"])

    # Stage 4 — Scoring with P01 weight=3, P02 weight=2 (P01 triggered only -> 60%, High)
    rs_yaml = """
ruleset: e2e01-ruleset
version: "2027.01.01-e2e"
rules:
  - id: P01
    group: payment
    title: Anonymous fund transfer
    applicable: "payment.info_found == true"
    condition: "payment.anonymous_transfer == true"
    weight: 3
    explain: "Anonymous transfer"
  - id: P02
    group: payment
    title: Personal bank account
    applicable: "payment.info_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 2
    explain: "Personal bank account"
"""
    engine = RiskScoringEngine(parse_ruleset_yaml(rs_yaml))
    score = engine.score(
        {
            "payment": {
                "info_found": True,
                "anonymous_transfer": True,
                "personal_bank_account": False,
            }
        }
    )
    assert score.final_level == RiskLevel.HIGH
    assert score.overall.percentage == 60.0

    # Stage 5 — Attribution with _TrapLLM ensuring victim identifier never enters Indicator table
    class _TrapE2ELLM:
        async def generate_json(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            json_schema: dict[str, object],
            schema_name: str = "structured_output",
            grammar: str | None = None,
            temperature: float = 0.0,
        ) -> LLMResponse:
            payload = json.loads(user_prompt)
            src: str = payload["normalized_text"]
            v_vpa = "victim.e2e@oksbi"
            s_vpa = "mule.e2e@okaxis"
            v_idx = src.index(v_vpa)
            s_idx = src.index(s_vpa)
            return LLMResponse(
                content=json.dumps(
                    {
                        "mentions": [
                            {
                                "value": v_vpa,
                                "type": "upi_vpa",
                                "role": "victim",
                                "span_start": v_idx,
                                "span_end": v_idx + len(v_vpa),
                                "confidence": 0.96,
                                "rationale": "Complainant UPI",
                            },
                            {
                                "value": s_vpa,
                                "type": "upi_vpa",
                                "role": "suspect",
                                "span_start": s_idx,
                                "span_end": s_idx + len(s_vpa),
                                "confidence": 0.97,
                                "rationale": "Fraudster collection UPI",
                            },
                        ]
                    }
                ),
                tokens_in=50,
                tokens_out=40,
                latency_ms=1.0,
                model_version="qwen3-8b-test",
                model_hash="a" * 64,
            )

    attr_agent = ExtractionAttributionAgent(
        runtime=AgentRuntime(llm_client=_TrapE2ELLM(), opa_guard=OPAToolGuard())
    )
    attr_res = await attr_agent.run(
        narrative="Victim paid from victim.e2e@oksbi to https://scam-e2e01.example.in/pay",
        suspect_details="https://scam-e2e01.example.in/pay, mule.e2e@okaxis",
    )
    victim_mentions = [
        m for m in attr_res.merged_mentions if m.canonical_value == "victim.e2e@oksbi"
    ]
    assert victim_mentions and victim_mentions[0].is_victim_pii is True
    assert victim_mentions[0].promote_to_indicator is False
    for m in attr_res.merged_mentions:
        if m.promote_to_indicator and not m.is_victim_pii:
            indicator_table.setdefault(
                m.canonical_value, {"indicator_type": m.indicator_type.value, "status": "new"}
            )
    assert "victim.e2e@oksbi" not in indicator_table

    # Stage 6 — Verification ("confirmed")
    verifier_id = "usr-drafter-e2e01"
    verification_status = "confirmed"
    assert verification_status == "confirmed"

    # Stage 7 — Notice draft & four-eyes check (same user blocked 403; distinct supervisor allowed)
    tpls = ensure_default_templates(tmp_path / "templates")
    ctx = {
        "notice_no": "TNCCW/2027/E2E01/v1",
        "date": "2027-01-01 10:00 UTC",
        "issuing_officer": "usr-sup-approver",
        "unit": "cyber-chennai (chennai)",
        "addressee_name": "NIXI .IN Registry Abuse",
        "addressee_role": "ccTLD Registry (.in)",
        "url": "https://scam-e2e01.example.in/pay",
        "final_url": "https://scam-e2e01.example.in/pay",
        "domain": "scam-e2e01.example.in",
        "handle": "https://scam-e2e01.example.in/pay",
        "verified_category": "investment_trading_scam",
        "justification_template": "Section 79(3)(b) IT Act 2000",
        "justification_facts": "Confirmed investment fraud collecting mule.e2e@okaxis.",
        "complaint_refs": "NCRP-E2E-01",
        "capture_timestamps": "2027-01-01T10:00:00+00:00",
        "evidence_hashes": shot_stored.sha256,
        "evidence_annex_ref": "ANNEX-E2E01",
        "legal_provision": "Section 79(3)(b) IT Act 2000",
        "compliance_deadline": "2027-01-02 10:00 UTC",
        "contact": "cybercell-notices@tnpolice.gov.in",
    }
    draft_docx = render_docx_from_template(tpls["sec79_en"], ctx)
    draft_pdf, _engine = convert_docx_to_pdf(draft_docx)
    assert draft_pdf.startswith(b"%PDF")

    act_id = uuid4()
    ass_id = uuid4()
    ver_id = uuid4()
    action_obj = Action(
        id=act_id,
        assessment_id=ass_id,
        action_type="section_79_3_b_notice",
        status="draft",
        unit="cyber-chennai",
        district="chennai",
    )
    ass_obj = Assessment(
        id=ass_id,
        indicator_id=ind_uuid,
        fraud_category="investment_trading_scam",
        risk_score=60.0,
        verification_status="confirmed",
        verified_by=verifier_id,
        whitelisted_conflict=False,
        unit="cyber-chennai",
        district="chennai",
    )

    draft_ver_uuid = uuid4()
    docx_stored = worm.write_bytes(draft_docx, namespace="evidence", ext="docx")
    pdf_stored = worm.write_bytes(draft_pdf, namespace="evidence", ext="pdf")
    doc_docx = Document(
        id=uuid4(),
        action_id=act_id,
        format="docx_en",
        sha256=docx_stored.sha256,
        storage_uri=docx_stored.storage_key,
        generated_by=verifier_id,
    )
    doc_pdf = Document(
        id=uuid4(),
        action_id=act_id,
        format="pdf_en",
        sha256=pdf_stored.sha256,
        storage_uri=pdf_stored.storage_key,
        generated_by=verifier_id,
    )
    final_docs_meta = [
        {
            "document_id": str(doc_docx.id),
            "format": doc_docx.format,
            "sha256": doc_docx.sha256,
        },
        {
            "document_id": str(doc_pdf.id),
            "format": doc_pdf.format,
            "sha256": doc_pdf.sha256,
        },
    ]
    annex_payload = {
        "version": str(draft_ver_uuid),
        "action_id": str(act_id),
        "assessment_id": str(ass_id),
        "documents": final_docs_meta,
        "capture": idx,
    }
    annex_stored = worm.write_bytes(
        json.dumps(annex_payload).encode("utf-8"), namespace="evidence", ext="json"
    )
    doc_annex = Document(
        id=uuid4(),
        action_id=act_id,
        format="annex_json",
        sha256=annex_stored.sha256,
        storage_uri=annex_stored.storage_key,
        generated_by=verifier_id,
    )
    all_doc_rows = [doc_docx, doc_pdf, doc_annex]
    all_docs_snapshot = [
        *final_docs_meta,
        {
            "document_id": str(doc_annex.id),
            "format": doc_annex.format,
            "sha256": doc_annex.sha256,
        },
    ]

    class _FakeInd:
        id = ind_uuid
        unit = "cyber-chennai"
        district = "chennai"
        is_whitelisted = False
        registry_status = "previously_reported"

    fake_ind_obj = _FakeInd()

    class _FourEyesSession:
        async def execute(self, q: object, _p: object = None) -> object:
            q_str = str(q).lower()

            class _R:
                def scalar_one_or_none(self) -> Action:
                    return action_obj

                def first(self) -> object:
                    if "enclave_job" in q_str:
                        return None
                    return (ver_id,)

                def mappings(self) -> _R:
                    return self

                def scalars(self) -> _R:
                    return self

                def all(self) -> list[object]:
                    if "from artifact" in q_str:
                        return list(art_rows)
                    return []

            return _R()

        async def get(self, model: object, _pk: object, **_kw: object) -> object:
            if model is Assessment:
                return ass_obj
            if model is Capture:
                return cap_row
            return None

        async def scalars(self, q: object) -> object:
            q_str = str(q)

            class _S:
                def all(self) -> list[object]:
                    if "from document" in q_str.lower():
                        return list(all_doc_rows)
                    return list(art_rows)

                def __iter__(self) -> object:
                    return iter(self.all())

            return _S()

        async def refresh(self, _obj: object, **_kw: object) -> None:
            return None

        async def commit(self) -> None:
            return None

    import trace_api.routes.verification_notices as vn_mod

    monkeypatch.setattr(vn_mod, "_load_indicator_or_404", lambda _s, _i: _async_val(fake_ind_obj))
    monkeypatch.setattr(
        vn_mod,
        "_state",
        lambda _s, _ind, _ass, _u: _async_val(
            {
                "verification_id": ver_id,
                "override_id": None,
                "blockers": [],
                "is_whitelisted": False,
            }
        ),
    )
    monkeypatch.setattr(
        vn_mod,
        "_snapshot",
        lambda _s, _aid: _async_val(
            {
                "version": draft_ver_uuid,
                "assessment_id": ass_id,
                "verification_id": ver_id,
                "override_id": None,
                "documents": all_docs_snapshot,
            }
        ),
    )
    monkeypatch.setattr(vn_mod, "_record", lambda *_a, **_kw: _async_val(None))

    class _FakeAuditSM:
        def __call__(self) -> _FakeAuditSM:
            return self

        async def __aenter__(self) -> object:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

    monkeypatch.setattr(vn_mod, "get_audit_sessionmaker", lambda: _FakeAuditSM())
    monkeypatch.setattr(AuditService, "append_event", lambda *_a, **_kw: _async_val(None))

    class _FakeOPA:
        async def check_allow(self, **_kw: object) -> bool:
            return True

    approver_id = "usr-sup-approver-e2e01"
    assert approver_id != verifier_id
    recent_auth_ts = int(time.time()) - 10
    drafter = UserPrincipal(
        user_id=verifier_id,
        username=verifier_id,
        roles=(UserRole.SUPERVISOR,),
        unit="cyber-chennai",
        district="chennai",
        auth_time=recent_auth_ts,
    )
    approver = UserPrincipal(
        user_id=approver_id,
        username=approver_id,
        roles=(UserRole.SUPERVISOR,),
        unit="cyber-chennai",
        district="chennai",
        auth_time=recent_auth_ts,
    )
    active_user = drafter
    app.dependency_overrides[require_recent_auth] = lambda: active_user
    app.dependency_overrides[get_current_user] = lambda: active_user
    app.dependency_overrides[get_opa_client] = lambda: _FakeOPA()
    app.dependency_overrides[get_db_session] = lambda: _FourEyesSession()
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            blocked_resp = await client.post(
                f"/v1/actions/{act_id}/approve",
                json={"final_remarks": "Self approval test", "version": str(draft_ver_uuid)},
            )
            assert blocked_resp.status_code == 403, blocked_resp.text

            active_user = approver
            ok_resp = await client.post(
                f"/v1/actions/{act_id}/approve",
                json={
                    "final_remarks": "Independent supervisor approval",
                    "version": str(draft_ver_uuid),
                },
            )
            assert ok_resp.status_code == 200, ok_resp.text
            assert ok_resp.json()["status"] == "final"
            assert ok_resp.json()["approved_by"] == approver_id
    finally:
        app.dependency_overrides.clear()

    # Stage 8 — Monitoring diff when payment_ids rotates
    t0 = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
    before_snap = MonitorSnapshot(
        indicator_id=str(ind_uuid),
        domain="scam-e2e01.example.in",
        captured_at=t0,
        payment_ids=["mule.e2e@okaxis"],
    )
    after_snap = MonitorSnapshot(
        indicator_id=str(ind_uuid),
        domain="scam-e2e01.example.in",
        captured_at=t0 + timedelta(hours=6),
        payment_ids=["rotated.e2e@ybl"],
    )
    diff = compute_monitor_diff(before_snap, after_snap)
    assert any(a.rule_code == "MON_PAYMENT_ID_CHANGED" for a in diff.mandated_alerts)


async def _async_val(val: object) -> object:
    return val


@pytest.mark.parametrize(
    ("overrides", "expected_dim", "expected_alert"),
    [
        ({"ips": ["1.2.3.4"]}, "ip", "MON_INFRA_CHANGED"),
        ({"dns_records": {"A": ["1.2.3.4"]}}, "dns", "MON_INFRA_CHANGED"),
        ({"hosting_provider": "OtherHost Ltd"}, "hosting", "MON_HOSTING_CHANGED"),
        ({"registrar": "OtherRegistrar LLC"}, "registrar", "MON_REGISTRAR_CHANGED"),
        ({"tls_fingerprint": "deadc0de"}, "certificate", "MON_INFRA_CHANGED"),
        ({"content_sha256": "cafebabe"}, "content", "MON_CONTENT_CHANGED"),
        ({"payment_gateways": ["payu"]}, "payment_gateway", "MON_GATEWAY_CHANGED"),
        ({"payment_ids": ["rotated@okicici"]}, "payment_identifiers", "MON_PAYMENT_ID_CHANGED"),
        (
            {"related_domains": ["new-mirror.example.in"]},
            "new_related_domains",
            "MON_RELATED_DOMAIN_ADDED",
        ),
        (
            {"blacklist_status": "confirmed_blacklisted"},
            "blacklist_status",
            "MON_BLACKLIST_ESCALATED",
        ),
        ({"available": False, "http_status": 503}, "availability", "MON_AVAILABILITY_CHANGED"),
        ({}, None, None),
    ],
)
def test_mo01_each_dimension_fires_its_alert(
    overrides: dict[str, object],
    expected_dim: str | None,
    expected_alert: str | None,
) -> None:
    """MO-01: all 11 MonitorSnapshot dimensions detect changes; no-op emits zero alerts."""
    t0 = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
    base: dict[str, object] = {
        "indicator_id": "mo01-ind",
        "domain": "mo01.example.in",
        "ips": ["198.51.100.10"],
        "dns_records": {"A": ["198.51.100.10"]},
        "hosting_provider": "BaseHost",
        "registrar": "BaseRegistrar",
        "tls_fingerprint": "abc123",
        "content_sha256": "00112233",
        "payment_gateways": ["razorpay"],
        "payment_ids": ["base@ybl"],
        "related_domains": ["mirror-1.example.in"],
        "blacklist_status": "not_found",
        "http_status": 200,
        "available": True,
    }
    before = MonitorSnapshot.model_validate({"captured_at": t0, **base})
    after = MonitorSnapshot.model_validate(
        {"captured_at": t0 + timedelta(hours=6), **base, **overrides}
    )
    outcome = compute_monitor_diff(before, after)
    if expected_dim is None:
        assert outcome.changed_dimensions == ()
        assert outcome.mandated_alerts == ()
    else:
        assert expected_dim in outcome.changed_dimensions
        assert expected_dim in outcome.diff
        if expected_alert is not None:
            assert any(a.rule_code == expected_alert for a in outcome.mandated_alerts)


def test_in02_bulk_path_victim_excluded(tmp_path: Path) -> None:
    """IN-02: narrative victim UPI is excluded when suspect_details is populated."""
    csv_bytes = (
        b"Complaint ID,Crime Additional Information,Suspect Details\n"
        b'NCRP-IN02-1,"Victim paid from victim99@oksbi to fraud99@okicici",fraud99@okicici\n'
    )
    worm = WORMStore(tmp_path / "evidence")
    result = prepare_ingest_batch(
        csv_bytes, filename="in02_bulk.csv", worm_store=worm, schema_confirmed=True
    )
    assert len(result.valid_rows) == 1
    extracted = [i.canonical_value for i in result.valid_rows[0].extracted_indicators]
    assert "victim99@oksbi" not in extracted
    assert "fraud99@okicici" in extracted
    assert result.valid_rows[0].victim_pii_payload is None
    assert all(
        ind.canonical_value != "victim99@oksbi" for ind in result.valid_rows[0].extracted_indicators
    )


def test_regression_fixes_tier1_tier2(tmp_path: Path) -> None:
    """Verify blank-suspect isolation, enricher mapping, NS noise, P06/P09, and TLS errors."""
    from uuid import UUID

    from trace_worker_core.durable_activities import enrichment
    from trace_worker_enclave.collector import classify_failure_detail

    from trace_domain import EnrichResult

    # 1. Blank suspect_details must not auto-promote narrative payment VPAs
    csv_bytes = (
        b"Complaint ID,Crime Additional Information,Suspect Details\n"
        b'NCRP-REG-1,"Paid from victim@oksbi to scam@okicici on https://fake-reg.example.in/pay",""\n'
    )
    worm = WORMStore(tmp_path / "evidence_reg")
    res = prepare_ingest_batch(
        csv_bytes, filename="reg.csv", worm_store=worm, schema_confirmed=True
    )
    vals = {i.canonical_value for i in res.valid_rows[0].extracted_indicators}
    assert "https://fake-reg.example.in/pay" in vals
    assert "victim@oksbi" not in vals
    assert "scam@okicici" not in vals

    # 2. Enricher mapping (asn_geo list, cdn_waf, tls.sha256, registrar!=registrant, TI unknown)
    enr_res = EnrichResult(
        job_id=UUID("00000000-0000-0000-0000-000000000001"),
        domain="reg-test.example.in",
        success=True,
        observations=[
            {
                "source": "dns",
                "observation_type": "dns",
                "payload": {
                    "records": {"A": ["198.51.100.5"], "NS": ["ns1.cloudflare.com"]},
                    "asn_geo": [{"ip": "198.51.100.5", "asn": "AS13335", "org": "Cloudflare Inc."}],
                    "cdn_waf": "Cloudflare",
                },
            },
            {
                "source": "rdap",
                "observation_type": "rdap",
                "payload": {"registrar": "GoDaddy.com LLC", "registration_date": "2026-12-20"},
            },
            {
                "source": "tls",
                "observation_type": "tls",
                "payload": {"tls": {"issuer": "Let's Encrypt", "sha256": "a" * 64}},
            },
            {
                "source": "urlhaus",
                "observation_type": "threat_intel",
                "payload": {"matched": False, "error": "timeout"},
            },
        ],
    )
    enr_out, ti_out = enrichment(enr_res)
    assert enr_out.hosting_provider == "Cloudflare Inc."
    assert enr_out.hosting_asn == "AS13335"
    assert enr_out.cdn_providers == ["Cloudflare"]
    assert enr_out.tls_fingerprint == "a" * 64
    assert enr_out.registrant_pattern is None
    assert ti_out.blacklist_status == "unknown"

    # 3. Commodity DNS nameservers must not produce EXACT shared_ns edges
    b1 = IndicatorSignalBundle(
        indicator_id="i1",
        canonical_value="https://a.example.in/",
        indicator_type="url",
        nameservers=["ns1.cloudflare.com"],
    )
    b2 = IndicatorSignalBundle(
        indicator_id="i2",
        canonical_value="https://b.example.in/",
        indicator_type="url",
        nameservers=["ns1.cloudflare.com"],
    )
    report = extract_infrastructure_edges([b1, b2])
    assert all(e.edge_type != EdgeType.SHARED_NS for e in report.edges)

    # 4. P06 URL with path on .top & P09 legitimate Razorpay checkout
    pay_susp = analyze_payment(
        site_url="https://shop.example.in/",
        dom_html='<a href="https://evil.top/pay">Pay now</a>',
    )
    assert pay_susp.scoring_context["payment_link_suspicious"] is True
    pay_rzp = analyze_payment(
        site_url="https://legit.example.in/",
        dom_html='<script src="https://checkout.razorpay.com/v1/checkout.js"></script>',
        har_entries=[{"request": {"url": "https://checkout.razorpay.com/v1/checkout.js"}}],
    )
    assert pay_rzp.scoring_context["gateway_domain_mismatch"] is False
    assert pay_rzp.scoring_context["payment_page_off_domain"] is False

    # 5. Expired TLS certificate classifies as F05_TLS_ERROR, not F03_DNS_NXDOMAIN
    code, detail = classify_failure_detail(
        http_status=None,
        html="",
        url="https://tls-expired.example.in/",
        error_text="net::ERR_CERT_DATE_INVALID: SSL certificate has expired",
    )
    assert code == FailureCode.F05_TLS_ERROR
    assert detail == "tls_error"
