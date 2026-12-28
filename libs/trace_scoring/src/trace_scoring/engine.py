"""Deterministic YAML Risk Scoring Engine with overrides and reproducible snapshots."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from trace_scoring.dsl import compile_expression, evaluate_expression
from trace_scoring.models import (
    LEVEL_RANK,
    ActionRecommendation,
    AssessmentScoreResult,
    EvaluatedFlag,
    RiskLevel,
    RuleGroup,
    RulesetConfig,
    ScoreBreakdown,
)

_TEMPLATE_FIELD_RE = re.compile(r"\{([a-zA-Z0-9_.]+)\}")


def default_ruleset_path() -> Path:
    candidates = [
        Path("config/rulesets/tn-ccw-default.yaml"),
        Path(__file__).resolve().parents[4] / "config" / "rulesets" / "tn-ccw-default.yaml",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[-1]


def load_ruleset(path: str | Path | None = None) -> RulesetConfig:
    """Load and validate a YAML scoring ruleset from disk."""
    target = Path(path) if path is not None else default_ruleset_path()
    return parse_ruleset_yaml(target.read_text(encoding="utf-8"))


def parse_ruleset_yaml(raw_yaml: str) -> RulesetConfig:
    """Parse and validate a YAML ruleset string, compiling all AST expressions upfront."""
    data = yaml.safe_load(raw_yaml) or {}
    cfg = RulesetConfig.model_validate(data)
    for rule in cfg.rules:
        compile_expression(rule.applicable)
        compile_expression(rule.condition)
    for ovr in cfg.overrides:
        compile_expression(ovr.when)
    return cfg


def _resolve_dotted(ctx: dict[str, Any], path: str) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _render_explanation(template: str, ctx: dict[str, Any]) -> str:
    def _sub(match: re.Match[str]) -> str:
        val = _resolve_dotted(ctx, match.group(1))
        if val is None or val == "":
            return "n/a"
        if isinstance(val, (list, tuple)):
            return ", ".join(str(x) for x in val[:5]) or "none"
        return str(val)

    return _TEMPLATE_FIELD_RE.sub(_sub, template)


def _percentage_to_level(pct: float, levels: dict[RiskLevel, float]) -> RiskLevel:
    crit = levels.get(RiskLevel.CRITICAL, 75.0)
    high = levels.get(RiskLevel.HIGH, 50.0)
    med = levels.get(RiskLevel.MEDIUM, 25.0)
    if pct >= crit:
        return RiskLevel.CRITICAL
    if pct >= high:
        return RiskLevel.HIGH
    if pct >= med:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def _build_breakdown(flags: list[EvaluatedFlag], levels: dict[RiskLevel, float]) -> ScoreBreakdown:
    applicable_flags = [f for f in flags if f.applicable]
    triggered_flags = [f for f in applicable_flags if f.triggered]
    weighted_score = sum(f.weight for f in triggered_flags)
    applicable_weight_sum = sum(f.weight for f in applicable_flags)
    insufficient = applicable_weight_sum == 0
    raw_pct = (
        round((len(triggered_flags) / len(applicable_flags)) * 100.0, 2)
        if applicable_flags
        else 0.0
    )
    pct = round((weighted_score / applicable_weight_sum) * 100.0, 2) if not insufficient else 0.0
    return ScoreBreakdown(
        triggered_count=len(triggered_flags),
        applicable_count=len(applicable_flags),
        raw_percentage=raw_pct,
        weighted_score=weighted_score,
        applicable_weight_sum=applicable_weight_sum,
        percentage=pct,
        level=RiskLevel.UNKNOWN if insufficient else _percentage_to_level(pct, levels),
        insufficient_evidence=insufficient,
        flags=flags,
    )


def _canonical_snapshot(
    snapshot: dict[str, Any], *, reference_time: datetime
) -> tuple[dict[str, Any], str]:
    normalized = deepcopy(snapshot)
    for key in ("payment", "domain", "content", "intelligence", "indicator", "evidence"):
        if key not in normalized or not isinstance(normalized[key], dict):
            normalized[key] = {}
    normalized.setdefault("_reference_time", reference_time.astimezone(UTC).isoformat())
    canonical_bytes = json.dumps(
        normalized, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False
    ).encode("utf-8")
    return normalized, hashlib.sha256(canonical_bytes).hexdigest()


class RiskScoringEngine:
    """Deterministic, reproducible YAML risk scoring engine (SCR-1..SCR-5)."""

    def __init__(self, ruleset: RulesetConfig | None = None) -> None:
        self.ruleset = ruleset or load_ruleset()

    def score(
        self,
        snapshot: dict[str, Any],
        *,
        reference_time: datetime | None = None,
    ) -> AssessmentScoreResult:
        """Evaluate all rules, compute Payment & Overall scores, and apply overrides."""
        ref_raw = snapshot.get("_reference_time")
        if reference_time is not None:
            ref_dt = reference_time.astimezone(UTC)
        elif isinstance(ref_raw, str) and ref_raw:
            ref_dt = datetime.fromisoformat(ref_raw.replace("Z", "+00:00")).astimezone(UTC)
        else:
            ref_dt = datetime.now(UTC)

        norm_snap, snap_sha = _canonical_snapshot(snapshot, reference_time=ref_dt)
        ctx: dict[str, Any] = {
            **norm_snap,
            "params": self.ruleset.params,
        }

        all_flags: list[EvaluatedFlag] = []
        triggered_by_group: dict[str, set[str]] = {g.value: set() for g in RuleGroup}

        for rule in self.ruleset.rules:
            is_app = evaluate_expression(rule.applicable, ctx=ctx, reference_time=ref_dt)
            is_trig = (
                evaluate_expression(rule.condition, ctx=ctx, reference_time=ref_dt)
                if is_app
                else False
            )
            if is_app and is_trig:
                triggered_by_group[rule.group.value].add(rule.id)

            all_flags.append(
                EvaluatedFlag(
                    id=rule.id,
                    group=rule.group,
                    title=rule.title,
                    weight=rule.weight,
                    applicable=is_app,
                    triggered=is_trig,
                    explanation=_render_explanation(rule.explain, ctx) if is_trig else "",
                )
            )

        payment_flags = [f for f in all_flags if f.group == RuleGroup.PAYMENT]
        payment_bd = _build_breakdown(payment_flags, self.ruleset.levels)
        overall_bd = _build_breakdown(all_flags, self.ruleset.levels)

        final_level = overall_bd.level
        status = "insufficient_evidence" if overall_bd.insufficient_evidence else "scored"
        notice_blocked = False
        overrides_applied: list[str] = []

        for ovr in self.ruleset.overrides:
            matched = evaluate_expression(
                ovr.when,
                ctx=ctx,
                triggered_by_group=triggered_by_group,
                reference_time=ref_dt,
            )
            if not matched:
                continue
            overrides_applied.append(ovr.id)
            if ovr.min_level is not None and LEVEL_RANK[ovr.min_level] > LEVEL_RANK[final_level]:
                final_level = ovr.min_level
            if ovr.status_override:
                status = ovr.status_override
            if ovr.block_notice:
                notice_blocked = True

        if notice_blocked or (overall_bd.insufficient_evidence and not overrides_applied):
            action = ActionRecommendation.VERIFY
        elif final_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            action = ActionRecommendation.NOTICE
        elif final_level == RiskLevel.MEDIUM:
            action = ActionRecommendation.VERIFY
        elif overall_bd.triggered_count > 0:
            action = ActionRecommendation.MONITOR
        else:
            action = ActionRecommendation.NONE

        return AssessmentScoreResult(
            ruleset_name=self.ruleset.ruleset,
            ruleset_version=self.ruleset.version,
            payment=payment_bd,
            overall=overall_bd,
            final_level=final_level,
            status=status,
            recommended_action=action,
            notice_blocked=notice_blocked,
            overrides_applied=overrides_applied,
            input_snapshot=norm_snap,
            snapshot_sha256=snap_sha,
        )
