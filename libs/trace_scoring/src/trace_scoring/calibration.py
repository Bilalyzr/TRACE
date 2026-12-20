"""Dry-run ruleset comparison (SCR-6) and score calibration reporting (SCR-7)."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from trace_domain import VerificationStatus
from trace_scoring.engine import RiskScoringEngine
from trace_scoring.models import LEVEL_RANK, RiskLevel, RulesetConfig


@dataclass(frozen=True)
class DryRunItemDelta:
    assessment_id: str
    old_percentage: float
    new_percentage: float
    delta_percentage: float
    old_level: RiskLevel
    new_level: RiskLevel
    notice_blocked_changed: bool


@dataclass(frozen=True)
class DryRunSummary:
    candidate_ruleset_version: str
    total_replayed: int
    upgraded_count: int
    downgraded_count: int
    unchanged_count: int
    mean_percentage_delta: float
    max_abs_delta: float
    deltas: tuple[DryRunItemDelta, ...]


def dry_run_ruleset(
    candidate: RulesetConfig,
    baseline_records: list[dict[str, Any]],
) -> DryRunSummary:
    """Replay historical assessments under candidate YAML ruleset before publishing (SCR-6).

    Each item in `baseline_records` expects:
    - `assessment_id`: str
    - `input_snapshot`: dict
    - `overall_percentage`: float (or `risk_score`)
    - `level`: str (optional; derived from `overall_percentage` if missing)
    - `notice_blocked`: bool (optional)
    """
    engine = RiskScoringEngine(candidate)
    deltas: list[DryRunItemDelta] = []
    upgraded = 0
    downgraded = 0
    unchanged = 0

    for rec in baseline_records:
        snap = dict(rec.get("input_snapshot") or {})
        new_res = engine.score(snap)
        old_pct = float(rec.get("overall_percentage", rec.get("risk_score", 0.0)))
        old_level_raw = str(rec.get("level") or "").lower()
        if old_level_raw in {lv.value for lv in RiskLevel}:
            old_level = RiskLevel(old_level_raw)
        else:
            old_level = (
                RiskLevel.CRITICAL
                if old_pct >= 75
                else RiskLevel.HIGH
                if old_pct >= 50
                else RiskLevel.MEDIUM
                if old_pct >= 25
                else RiskLevel.LOW
            )
        old_blocked = bool(rec.get("notice_blocked", False))

        old_rank = LEVEL_RANK[old_level]
        new_rank = LEVEL_RANK[new_res.final_level]
        if new_rank > old_rank:
            upgraded += 1
        elif new_rank < old_rank:
            downgraded += 1
        else:
            unchanged += 1

        deltas.append(
            DryRunItemDelta(
                assessment_id=str(rec.get("assessment_id", "")),
                old_percentage=round(old_pct, 2),
                new_percentage=new_res.overall.percentage,
                delta_percentage=round(new_res.overall.percentage - old_pct, 2),
                old_level=old_level,
                new_level=new_res.final_level,
                notice_blocked_changed=(old_blocked != new_res.notice_blocked),
            )
        )

    total = len(deltas)
    mean_delta = round(sum(d.delta_percentage for d in deltas) / total, 2) if total else 0.0
    max_delta = round(max((abs(d.delta_percentage) for d in deltas), default=0.0), 2)
    return DryRunSummary(
        candidate_ruleset_version=candidate.version,
        total_replayed=total,
        upgraded_count=upgraded,
        downgraded_count=downgraded,
        unchanged_count=unchanged,
        mean_percentage_delta=mean_delta,
        max_abs_delta=max_delta,
        deltas=tuple(deltas),
    )


def generate_calibration_report(
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare risk score levels against human verification verdicts per ruleset version (SCR-7)."""
    by_version_level: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: {
            lv.value: {
                "total": 0,
                "confirmed": 0,
                "rejected_or_benign": 0,
                "pending": 0,
                "requires_further_examination": 0,
            }
            for lv in RiskLevel
        }
    )

    for rec in records:
        ver = str(rec.get("ruleset_version") or "unknown")
        lvl = str(rec.get("level") or RiskLevel.LOW.value).lower()
        if lvl not in by_version_level[ver]:
            lvl = RiskLevel.LOW.value
        vstatus = str(rec.get("verification_status") or VerificationStatus.PENDING.value).lower()
        bucket = by_version_level[ver][lvl]
        bucket["total"] += 1
        if vstatus == VerificationStatus.CONFIRMED.value:
            bucket["confirmed"] += 1
        elif vstatus in (
            VerificationStatus.REJECTED.value,
            VerificationStatus.BENIGN_FALSE_POSITIVE.value,
        ):
            bucket["rejected_or_benign"] += 1
        elif vstatus == VerificationStatus.REQUIRES_FURTHER_EXAMINATION.value:
            bucket["requires_further_examination"] += 1
        else:
            bucket["pending"] += 1

    summary: dict[str, Any] = {}
    for ver, buckets in by_version_level.items():
        ver_out: dict[str, Any] = {}
        for lvl, counts in buckets.items():
            decided = counts["confirmed"] + counts["rejected_or_benign"]
            precision = round(counts["confirmed"] / decided, 4) if decided > 0 else None
            fp_rate = round(counts["rejected_or_benign"] / decided, 4) if decided > 0 else None
            ver_out[lvl] = {
                **counts,
                "decided_count": decided,
                "confirmed_precision": precision,
                "false_positive_rate": fp_rate,
            }
        summary[ver] = ver_out
    return {"versions": summary}
