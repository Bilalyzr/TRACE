"""Unit & Hypothesis property tests for YAML Risk Scoring Engine (SCR-1..SCR-7)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from trace_scoring import (
    ActionRecommendation,
    RiskLevel,
    RiskScoringEngine,
    RuleDefinition,
    RuleExpressionError,
    RuleGroup,
    RulesetConfig,
    dry_run_ruleset,
    evaluate_expression,
    generate_calibration_report,
    load_ruleset,
    parse_ruleset_yaml,
)


def test_default_ruleset_contains_all_43_appendix_a_rules() -> None:
    cfg = load_ruleset()
    ids = {r.id for r in cfg.rules}
    expected = (
        {f"P{i:02d}" for i in range(1, 17)}
        | {f"D{i:02d}" for i in range(1, 10)}
        | {f"C{i:02d}" for i in range(1, 12)}
        | {f"I{i:02d}" for i in range(1, 8)}
    )
    assert expected == ids
    assert cfg.ruleset == "tn-ccw-default"
    assert len(cfg.overrides) >= 3


def test_dsl_safety_rejects_arbitrary_calls_and_syntax() -> None:
    with pytest.raises(RuleExpressionError):
        evaluate_expression("__import__('os').system('echo pwn')", ctx={})
    with pytest.raises(RuleExpressionError):
        evaluate_expression("payment.info_found.bit_length()", ctx={"payment": {"info_found": 1}})
    with pytest.raises(RuleExpressionError):
        evaluate_expression("invalid === syntax", ctx={})

    assert evaluate_expression("payment.nonexistent == None", ctx={"payment": {}}) is True
    assert evaluate_expression("days_since(None) < 90", ctx={}) is False
    assert (
        evaluate_expression(
            "days_since(domain.created_at) < 90",
            ctx={"domain": {"created_at": (datetime.now(UTC) - timedelta(days=10)).isoformat()}},
        )
        is True
    )


def test_formula_and_appendix_a3_overrides_and_whitelist_suppression() -> None:
    engine = RiskScoringEngine()

    # 1. C02 (fake govt/bank identity) + P01 (payment flag) -> minimum HIGH even with low %
    snap_govt = {
        "payment": {"info_found": True, "anonymous_transfer": True},
        "content": {"analyzed": True, "fake_govt_or_institutional_identity": True},
    }
    res_govt = engine.score(snap_govt, reference_time=datetime(2026, 12, 20, tzinfo=UTC))
    # Payment applicable: P01(8), P11(8), P12(9), P16(6) => sum=31; triggered P01(8) => 25.81%
    assert res_govt.payment.weighted_score == 8
    assert res_govt.payment.applicable_weight_sum == 31
    assert res_govt.payment.percentage == pytest.approx(25.81, abs=0.01)
    assert "OVR_GOVT_FINANCIAL_PAYMENT" in res_govt.overrides_applied
    assert res_govt.final_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert res_govt.recommended_action == ActionRecommendation.NOTICE

    # 2. C07 + D06 against bank/payment brand -> CRITICAL
    snap_bank = {
        "domain": {"lookalike_checked": True, "is_lookalike": True, "brand_category": "bank"},
        "content": {"analyzed": True, "credential_harvesting": True},
    }
    res_bank = engine.score(snap_bank, reference_time=datetime(2026, 12, 20, tzinfo=UTC))
    assert "OVR_BANK_CREDENTIAL_LOOKALIKE" in res_bank.overrides_applied
    assert res_bank.final_level == RiskLevel.CRITICAL

    # 3. Whitelisted + any flag -> score shown, mandatory review status, notice BLOCKED
    snap_wl = {
        "indicator": {"is_whitelisted": True},
        "payment": {"info_found": True, "anonymous_transfer": True},
        "content": {"analyzed": True, "fake_govt_or_institutional_identity": True},
    }
    res_wl = engine.score(snap_wl, reference_time=datetime(2026, 12, 20, tzinfo=UTC))
    assert res_wl.overall.percentage > 0.0
    assert res_wl.status == "Whitelist conflict, mandatory review"
    assert res_wl.notice_blocked is True
    assert res_wl.recommended_action != ActionRecommendation.NOTICE


@given(
    weights=st.lists(st.integers(min_value=1, max_value=20), min_size=2, max_size=12),
    base_mask=st.lists(st.booleans(), min_size=2, max_size=12),
    extra_weight=st.integers(min_value=1, max_value=20),
)
def test_hypothesis_scoring_monotonicity_and_reproducibility(
    weights: list[int], base_mask: list[bool], extra_weight: int
) -> None:
    """Property test: adding a triggered flag NEVER lowers the score, and output is reproducible."""
    n = min(len(weights), len(base_mask))
    w_slice = weights[:n]
    m_slice = base_mask[:n]
    if all(m_slice):
        m_slice[0] = False

    rules = [
        RuleDefinition(
            id=f"R{i:02d}",
            group=RuleGroup.CONTENT,
            title=f"Rule {i}",
            applicable="content.analyzed == true",
            condition=f"content.f{i} == true",
            weight=w,
            explain="Triggered",
        )
        for i, w in enumerate(w_slice)
    ]
    cfg = RulesetConfig(ruleset="prop-test", version="1.0.0", rules=rules)
    engine = RiskScoringEngine(cfg)

    snap_before = {"content": {"analyzed": True, **{f"f{i}": m_slice[i] for i in range(n)}}}
    fixed_ts = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
    res_before = engine.score(snap_before, reference_time=fixed_ts)

    # Case A: Flip an already-applicable untriggered flag to True -> score >= before
    flipped_idx = m_slice.index(False)
    snap_flipped = {
        "content": {
            "analyzed": True,
            **{f"f{i}": (True if i == flipped_idx else m_slice[i]) for i in range(n)},
        }
    }
    res_flipped = engine.score(snap_flipped, reference_time=fixed_ts)
    assert res_flipped.overall.percentage >= res_before.overall.percentage

    # Case B: Append a brand-new applicable + triggered rule -> (a+w)/(b+w) >= a/b always
    cfg_plus = RulesetConfig(
        ruleset="prop-test",
        version="1.0.1",
        rules=[
            *rules,
            RuleDefinition(
                id="R99",
                group=RuleGroup.CONTENT,
                title="Extra triggered rule",
                applicable="content.analyzed == true",
                condition="content.extra == true",
                weight=extra_weight,
                explain="Extra",
            ),
        ],
    )
    res_plus = RiskScoringEngine(cfg_plus).score(
        {"content": {**snap_before["content"], "extra": True}},
        reference_time=fixed_ts,
    )
    assert res_plus.overall.percentage + 0.01 >= res_before.overall.percentage

    # Exact bit-for-bit reproducibility
    res_repeat = engine.score(snap_before, reference_time=fixed_ts)
    assert res_repeat.snapshot_sha256 == res_before.snapshot_sha256
    assert res_repeat.overall.percentage == res_before.overall.percentage
    assert res_repeat.final_level == res_before.final_level


def test_dry_run_ruleset_and_calibration_report() -> None:
    baseline_yaml = """
ruleset: test-rs
version: "2026.12.1"
rules:
  - id: P01
    group: payment
    title: Anonymous
    applicable: "payment.info_found == true"
    condition: "payment.anonymous == true"
    weight: 4
    explain: "Anon"
  - id: C03
    group: content
    title: Unrealistic
    applicable: "content.analyzed == true"
    condition: "content.unrealistic == true"
    weight: 6
    explain: "Unrealistic"
overrides:
  - id: OVR_WL
    when: "indicator.is_whitelisted == true and any_flag()"
    status_override: "Whitelist conflict, mandatory review"
    block_notice: true
"""
    candidate_yaml = baseline_yaml.replace("weight: 4", "weight: 10").replace(
        "2026.12.1", "2026.12.2"
    )
    base_eng = RiskScoringEngine(parse_ruleset_yaml(baseline_yaml))
    cand_cfg = parse_ruleset_yaml(candidate_yaml)

    snap = {"payment": {"info_found": True, "anonymous": True}, "content": {"analyzed": True}}
    base_res = base_eng.score(snap, reference_time=datetime(2026, 12, 20, tzinfo=UTC))

    summary = dry_run_ruleset(
        cand_cfg,
        [
            {
                "assessment_id": "a-1",
                "input_snapshot": base_res.input_snapshot,
                "overall_percentage": base_res.overall.percentage,
                "level": base_res.final_level.value,
                "notice_blocked": False,
            }
        ],
    )
    assert summary.total_replayed == 1
    assert summary.upgraded_count == 1
    assert summary.deltas[0].new_percentage > summary.deltas[0].old_percentage

    cal = generate_calibration_report(
        [
            {
                "ruleset_version": "2026.12.1",
                "level": "critical",
                "verification_status": "confirmed",
            },
            {
                "ruleset_version": "2026.12.1",
                "level": "critical",
                "verification_status": "benign_false_positive",
            },
            {"ruleset_version": "2026.12.1", "level": "low", "verification_status": "rejected"},
        ]
    )
    crit_stats = cal["versions"]["2026.12.1"]["critical"]
    assert crit_stats["confirmed"] == 1
    assert crit_stats["rejected_or_benign"] == 1
    assert crit_stats["confirmed_precision"] == 0.5
