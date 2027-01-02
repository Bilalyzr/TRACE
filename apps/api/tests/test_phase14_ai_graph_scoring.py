"""Phase 14 acceptance tests: Local AI manifest/context/modes, Graph provenance & Scoring."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from trace_api.auth import get_current_user, get_opa_client
from trace_api.db.session import get_db_session
from trace_api.main import app
from trace_worker_core.durable_activities import extract_page_reference_hosts
from trace_worker_core.workflows.activities import CoreWorkflowActivities
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    ContentKitOutcome,
    EnrichmentOutcome,
    IndicatorWorkflowInput,
    PaymentOutcome,
    RegistryResolution,
    ThreatIntelOutcome,
)

from trace_agents import LLMResponse, load_model_manifest
from trace_domain import UserPrincipal, UserRole
from trace_graph import (
    EdgeStrength,
    EdgeType,
    IndicatorSignalBundle,
    extract_infrastructure_edges,
)
from trace_scoring import RiskScoringEngine, parse_ruleset_yaml

_ORACLE_YAML = """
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
    explain: "Anonymous transfer detected ({payment.modes})."
  - id: P02
    group: payment
    title: "Payment directed to a personal/individual bank account"
    applicable: "payment.bank_details_found == true"
    condition: "payment.personal_bank_account == true"
    weight: 2
    explain: "Personal bank account detected."
"""


class _CapturingMockLLM:
    def __init__(self, response_obj: dict[str, Any], *, model_version: str = "mock-080") -> None:
        self._response_obj = response_obj
        self._model_version = model_version
        self.last_user_payload: dict[str, Any] = {}

    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str = "structured_output",
        grammar: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        self.last_user_payload = json.loads(user_prompt)
        return LLMResponse(
            content=json.dumps(self._response_obj),
            tokens_in=64,
            tokens_out=48,
            latency_ms=5.0,
            model_version=self._model_version,
            model_hash="0" * 64,
        )


def test_p14_manifest_metadata_fail_closed_and_eval_mode_label(tmp_path: Path) -> None:
    """14.1 / D-F04: Qwen entries carry non-secret metadata without fabricated SHA-256 hashes."""
    entries = {e.id: e for e in load_model_manifest()}
    for mid in ("Qwen3-14B", "Qwen2.5-VL-7B-Instruct", "Qwen3-32B"):
        assert mid in entries
        m = entries[mid]
        assert m.license == "Apache-2.0"
        assert m.quantization != "unknown"
        assert m.version == "pending"
        # Must remain unpinned until real local weight tar archives are hashed (Phase 17 B3).
        assert m.weights_sha256 == ""

    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    import asyncio

    from eval.run_eval import evaluate_dataset

    ds = tmp_path / "mini.jsonl"
    ds.write_text(
        json.dumps(
            {
                "text": "Apply job offer at http://evil-job.example.in pay fee to mule@okaxis.",
                "language": "english",
                "gold_category": "job_recruitment_scam",
                "gold_mentions": [
                    {"value": "http://evil-job.example.in", "type": "url", "role": "suspect"},
                    {"value": "mule@okaxis", "type": "upi_vpa", "role": "suspect"},
                ],
                "hallucination_probes": ["invented-fake-domain.invalid"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    report = asyncio.run(evaluate_dataset(ds, reports_dir=tmp_path / "reports"))
    assert report["eval_mode"] == "offline_deterministic_eval"
    assert report["classification_eval_mode"] == "rule_baseline"
    assert report["hallucination_rejection_rate"] == 1.0
    md = (tmp_path / "reports" / "eval_report.md").read_text(encoding="utf-8")
    assert "offline_deterministic_eval" in md


@pytest.mark.asyncio
async def test_p14_classifier_no_fake_ids_full_context_and_mode_separation() -> None:
    """14.3 / 14.4: zero fake evd-* IDs; explicit mode labels; full context; C05 != C06."""
    inp = IndicatorWorkflowInput(
        indicator_id="ind-syn001",
        url_or_value="http://trace-fixture.test/job",
    )
    real_cap_id = str(uuid4())
    enr = EnrichmentOutcome(
        domain="trace-fixture.test",
        ips=["192.0.2.10"],
        hosting_provider="Fixture Host",
        registrar="Fixture Registrar",
    )
    reg = RegistryResolution(
        indicator_id="ind-syn001",
        canonical_value="http://trace-fixture.test/job",
        registry_status="previously_reported",
        is_whitelisted=False,
        prior_observations=1,
    )
    pay = PaymentOutcome(modes=["upi"], vpas=["fee@okaxis"], red_flags=["P01"])
    cnt = ContentKitOutcome(
        claimed_entity="Fixture Jobs",
        red_flags=["C03"],
        scoring_context={"analyzed": True, "unrealistic_offers": True},
    )
    ti = ThreatIntelOutcome(checked=True, matched=False, blacklist_status="not_found")

    # 1. No evidence + no LLM -> unavailable, empty evidence_ids (NO fake evd-*!)
    no_ev_calc = CoreWorkflowActivities(classification_llm=None)
    unavail = await no_ev_calc.run_classification(
        inp,
        CaptureOutcome(success=False, final_url="", http_status=404, evidence_ids=[]),
        pay,
        cnt,
        ti,
    )
    assert unavail.mode == "unavailable"
    assert unavail.confidence == 0.0
    assert unavail.evidence_ids == []
    assert unavail.website_type == "unknown"
    assert unavail.fraud_type == "suspicious_undetermined"

    # 2. Evidence present + no LLM -> deterministic_fallback (0.75), clearly labeled
    fb = await no_ev_calc.run_classification(
        inp,
        CaptureOutcome(
            success=True,
            final_url="http://trace-fixture.test/job-info",
            http_status=200,
            evidence_ids=[real_cap_id],
        ),
        pay,
        cnt,
        ti,
    )
    assert fb.mode == "deterministic_fallback"
    assert fb.confidence == 0.75
    assert "fallback" in fb.rationale.lower()
    assert fb.evidence_ids == [real_cap_id]
    assert fb.website_type != fb.fraud_type

    # 3. Mock 0.80 fixture LLM receives full context & keeps C05 != C06
    mock_llm = _CapturingMockLLM(
        {
            "primary_category": "job_recruitment_scam",
            "website_type": "Job/recruitment site",
            "fraud_type": "Suspected fake job/recruitment",
            "secondary_categories": [],
            "confidence": 0.80,
            "claims": [
                {
                    "statement": "Job offer demands UPI fee",
                    "evidence_ids": [real_cap_id],
                }
            ],
            "rationale": "Grounded mock fixture classification.",
            "evidence_ids": [real_cap_id],
        },
        model_version="syn001-mock-v1",
    )
    mock_calc = CoreWorkflowActivities(classification_llm=mock_llm)
    mock_res = await mock_calc.run_classification(
        inp,
        CaptureOutcome(
            success=True,
            final_url="http://trace-fixture.test/job-info",
            http_status=200,
            evidence_ids=[real_cap_id],
        ),
        pay,
        cnt,
        ti,
        enr=enr,
        reg=reg,
        complaint_narrative_summary="Redacted job fee narrative",
        graph_context={"linked_blacklisted_domains": 0},
        mode_override="mock_fixture",
    )
    assert mock_res.mode == "mock_fixture"
    assert mock_res.confidence == 0.80
    assert mock_res.website_type == "Job/recruitment site"
    assert mock_res.fraud_type == "Suspected fake job/recruitment"
    assert mock_res.website_type != mock_res.fraud_type
    assert mock_llm.last_user_payload["complaint_narrative_summary"] == "Redacted job fee narrative"
    assert mock_llm.last_user_payload["domain_infra"]["hosting_provider"] == "Fixture Host"
    assert mock_llm.last_user_payload["payment_summary"]["modes"] == ["upi"]
    assert mock_llm.last_user_payload["indicator_history"]["registry_status"] == (
        "previously_reported"
    )

    # 4. Invalid hallucinated citation -> fallback_validation_failed
    bad_llm = _CapturingMockLLM(
        {
            "primary_category": "job_recruitment_scam",
            "secondary_categories": [],
            "confidence": 0.99,
            "claims": [{"statement": "Bad", "evidence_ids": ["invented-999"]}],
            "rationale": "Hallucinated citation",
            "evidence_ids": ["invented-999"],
        }
    )
    bad_res = await CoreWorkflowActivities(classification_llm=bad_llm).run_classification(
        inp,
        CaptureOutcome(
            success=True,
            final_url="http://trace-fixture.test/job-info",
            http_status=200,
            evidence_ids=[real_cap_id],
        ),
        pay,
        cnt,
        ti,
    )
    assert bad_res.mode == "fallback_validation_failed"
    assert bad_res.confidence == 0.0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text_value", "whitelisted", "expected"),
    [
        ("Guaranteed job after paying a registration fee", False, "job_recruitment_scam"),
        ("Guaranteed loan with no checks", False, "instant_loan_app_scam"),
        ("Library opening hours", True, "benign_legitimate"),
        ("Library opening hours", False, "suspicious_undetermined"),
        ("Guaranteed job after paying a registration fee", True, "job_recruitment_scam"),
    ],
)
async def test_rs02_fallback_recommendation(
    text_value: str, whitelisted: bool, expected: str
) -> None:
    activities = CoreWorkflowActivities(classification_llm=None)
    inp = IndicatorWorkflowInput(str(uuid4()), "https://fixture.invalid/")
    cap = CaptureOutcome(
        True,
        inp.url_or_value,
        200,
        visible_text=text_value,
        dom_html=f"<p>{text_value}</p>",
        evidence_ids=[str(uuid4())],
    )
    cnt = await activities.analyze_content_kit_activity(inp, cap)
    result = await activities.run_classification(
        inp,
        cap,
        PaymentOutcome(),
        cnt,
        ThreatIntelOutcome(),
        reg=RegistryResolution(
            inp.indicator_id,
            inp.url_or_value,
            "whitelisted_benign" if whitelisted else "new",
            whitelisted,
        ),
    )
    assert result.primary_category == result.fraud_type == expected
    assert result.recommendation_only and result.evidence_ids == cap.evidence_ids
    assert result.mode == "deterministic_fallback"


def test_p14_graph_page_refs_source_provenance_and_redacted_registrant() -> None:
    """14.2: DOM page references expanded; all edges carry source; privacy placeholders dropped."""
    html = """
    <html><body>
      <a href="/local-path">Local</a>
      <a href="https://partner-fraud.invalid/pay">Pay</a>
      <script src="https://cdn-kit.invalid/checkout.js"></script>
      <iframe src="https://frame-pay.invalid/embed"></iframe>
      <img src="https://assets-scam.invalid/logo.png" />
      <form action="https://collector.invalid/submit"></form>
      <a href="mailto:test@example.invalid">Mail</a>
      <a href="javascript:void(0)">JS</a>
      <img src="data:image/png;base64,AAAA" />
    </body></html>
    """
    refs = extract_page_reference_hosts(html, "https://self.invalid/home")
    assert refs == [
        "assets-scam.invalid",
        "cdn-kit.invalid",
        "collector.invalid",
        "frame-pay.invalid",
        "partner-fraud.invalid",
    ]

    ev_a, ev_b = str(uuid4()), str(uuid4())
    b_a = IndicatorSignalBundle(
        indicator_id="a",
        canonical_value="https://a.invalid",
        ips=["198.51.100.1"],
        historical_ips=["203.0.113.1"],
        nameservers=["ns1.own.invalid"],
        cert_fingerprints_or_sans=["tls_sha256:aaa"],
        registrant_pattern="REDACTED FOR PRIVACY",
        gateway_merchant_ids=["MERCH_1"],
        vpas=["shared@okaxis"],
        redirect_targets=["b.invalid"],
        page_references=["b.invalid"],
        favicon_mmh3=101,
        dom_simhash="ffffffffffffffff",
        screenshot_phash="aaaaaaaaaaaaaaaa",
        text_embedding=[0.9, 0.1, 0.0],
        evidence_ids=[ev_a],
    )
    b_b = IndicatorSignalBundle(
        indicator_id="b",
        canonical_value="https://b.invalid",
        ips=["198.51.100.1"],
        historical_ips=["203.0.113.1"],
        nameservers=["ns1.own.invalid"],
        cert_fingerprints_or_sans=["tls_sha256:aaa"],
        registrant_pattern="REDACTED FOR PRIVACY",
        gateway_merchant_ids=["MERCH_1"],
        vpas=["shared@okaxis"],
        favicon_mmh3=101,
        dom_simhash="ffffffffffffffff",
        screenshot_phash="aaaaaaaaaaaaaaaa",
        text_embedding=[0.9, 0.1, 0.0],
        evidence_ids=[ev_b],
    )
    rep = extract_infrastructure_edges([b_a, b_b])
    observed_types = {e.edge_type for e in rep.edges}
    # Privacy-redacted registrant MUST NOT emit shared_registrant_pattern edge.
    assert EdgeType.SHARED_REGISTRANT_PATTERN not in observed_types
    assert (set(EdgeType) - {EdgeType.SHARED_REGISTRANT_PATTERN}).issubset(observed_types)
    for edge in rep.edges:
        assert str(edge.evidence.get("source", "")).strip() != ""
        assert edge.evidence.get("src_evidence_ids") == [ev_a]
        assert edge.evidence.get("dst_evidence_ids") == [ev_b]
    hist = [e for e in rep.edges if e.edge_type == EdgeType.HISTORICAL_IP]
    assert hist and all(e.strength == EdgeStrength.WEAK for e in hist)


@pytest.mark.asyncio
async def test_p14_scoring_no_proxies_failed_capture_unknown_and_syn001_oracle() -> None:
    """14.5 / 14.6: eliminates I04/I07 proxies, failed capture -> unknown, SYN-001 50%/60%/High."""
    calc = CoreWorkflowActivities()
    reg = RegistryResolution(
        indicator_id="ind-solo",
        canonical_value="https://solo.invalid",
        registry_status="previously_reported",
        is_whitelisted=False,
        prior_observations=3,
    )
    enr_empty = EnrichmentOutcome(
        domain="solo.invalid",
        dns_checked=False,
        rdap_checked=False,
        tls_checked=False,
        lookalike_checked=False,
    )
    pay = PaymentOutcome(
        modes=["upi"],
        vpas=["solo@okaxis"],
        scoring_context={"info_found": True, "modes": ["upi"], "vpas": ["solo@okaxis"]},
    )
    ti_hit = ThreatIntelOutcome(checked=True, matched=True, blacklist_status="reported")
    cnt = ContentKitOutcome(scoring_context={"analyzed": False})

    # Solo TI hit + prior_observations=3 MUST NOT trigger I04 or I07 without real graph/reuse!
    no_proxy = await calc.run_scoring(reg, enr_empty, ti_hit, pay, cnt)
    assert "I04" not in no_proxy.triggered_flags
    assert "I07" not in no_proxy.triggered_flags
    assert no_proxy.input_snapshot["intelligence"]["linked_blacklisted_domains"] == 0
    assert no_proxy.input_snapshot["intelligence"]["reused_payment_ids"] == 0

    # Adding a second distinct indicator sharing the VPA legitimately triggers I07!
    calc.state.bundles["ind-other"] = IndicatorSignalBundle(
        indicator_id="ind-other",
        canonical_value="https://other.invalid",
        vpas=["solo@okaxis"],
    )
    reused = await calc.run_scoring(reg, enr_empty, ti_hit, pay, cnt)
    assert "I07" in reused.triggered_flags
    assert reused.input_snapshot["intelligence"]["reused_payment_ids"] == 1

    # Failed capture with no domain/TI evidence -> Unknown / insufficient_evidence (never 0%)
    failed = await calc.run_scoring(
        RegistryResolution("ind-fail", "https://dead.invalid", "new", False),
        enr_empty,
        ThreatIntelOutcome(checked=False, matched=False, blacklist_status="unknown"),
        pay,
        ContentKitOutcome(scoring_context={"analyzed": True, "unrealistic_offers": True}),
        capture_failed=True,
    )
    assert failed.status == "insufficient_evidence"
    assert failed.final_level == "unknown"
    assert failed.recommended_action == "verify"

    # SYN-001 oracle via CoreWorkflowActivities.run_scoring
    oracle_calc = CoreWorkflowActivities(
        scoring_engine=RiskScoringEngine(parse_ruleset_yaml(_ORACLE_YAML))
    )
    oracle_res = await oracle_calc.run_scoring(
        RegistryResolution("syn-1", "http://trace-fixture.test/job", "new", False),
        enr_empty,
        ThreatIntelOutcome(checked=True, matched=False, blacklist_status="not_found"),
        PaymentOutcome(
            scoring_context={
                "info_found": True,
                "anonymous_transfer": True,
                "bank_details_found": True,
                "personal_bank_account": False,
                "modes": ["upi"],
            }
        ),
        ContentKitOutcome(scoring_context={"analyzed": False}),
    )
    assert oracle_res.raw_percentage == 50.0
    assert oracle_res.overall_percentage == 60.0
    assert oracle_res.final_level == "high"
    assert len(oracle_res.snapshot_sha256) == 64
    assert oracle_res.snapshot_sha256 != ""
    _ = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)


@pytest.mark.asyncio
async def test_p14_model_promotion_gate_enforces_manifest_pin_and_metrics() -> None:
    """14.7 / MDL-3: unpinned models and regressed eval metrics are rejected with HTTP 400."""

    class _AllowOPA:
        async def check_allow(self, **_kwargs: Any) -> bool:
            return True

    async def _fake_user() -> UserPrincipal:
        return UserPrincipal(
            user_id="cfg-admin-p14",
            username="cfg-admin-p14",
            roles=(UserRole.CONFIG_ADMIN,),
            unit="hq",
            district="statewide",
            auth_time=int(datetime.now(UTC).timestamp()),
        )

    async def _fake_db() -> Any:
        yield None

    app.dependency_overrides[get_current_user] = _fake_user
    app.dependency_overrides[get_opa_client] = lambda: _AllowOPA()
    app.dependency_overrides[get_db_session] = _fake_db
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            cases = [
                # Unpinned Qwen3-14B (weights_sha256: null)
                {
                    "artifact_type": "model",
                    "artifact_id": "Qwen3-14B",
                    "version_tag": "v1",
                    "sha256": "a" * 64,
                    "eval_passed": True,
                },
                # Unknown model ID
                {
                    "artifact_type": "model",
                    "artifact_id": "unlisted-model",
                    "version_tag": "v1",
                    "sha256": "a" * 64,
                    "eval_passed": True,
                },
                # Macro-F1 below 0.75
                {
                    "artifact_type": "prompt",
                    "artifact_id": "classification",
                    "version_tag": "v2",
                    "sha256": "b" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"classification_macro_f1": 0.60},
                },
                # Hallucination rejection below 1.0
                {
                    "artifact_type": "prompt",
                    "artifact_id": "extraction",
                    "version_tag": "v2",
                    "sha256": "b" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"hallucination_rejection_rate": 0.99},
                },
                # Victim leak > 0
                {
                    "artifact_type": "prompt",
                    "artifact_id": "extraction",
                    "version_tag": "v2",
                    "sha256": "b" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"victim_to_indicator_leaks": 1},
                },
                # Victim->suspect error rate > 0.01
                {
                    "artifact_type": "prompt",
                    "artifact_id": "extraction",
                    "version_tag": "v2",
                    "sha256": "b" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"victim_to_suspect_error_rate": 0.02},
                },
                # Role accuracy < 0.90
                {
                    "artifact_type": "prompt",
                    "artifact_id": "extraction",
                    "version_tag": "v2",
                    "sha256": "b" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"role_attribution_accuracy": 0.85},
                },
            ]
            for payload in cases:
                resp = await client.post("/v1/models/promote", json=payload)
                assert resp.status_code == 400, f"Expected 400 for {payload}, got {resp.text}"
    finally:
        app.dependency_overrides.clear()
