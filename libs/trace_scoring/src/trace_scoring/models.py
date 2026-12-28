"""Pydantic v2 data contracts for the TRACE YAML Risk Scoring Engine (SCR-1..SCR-7)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RiskLevel(StrEnum):
    """Standardized risk levels (PRD Appendix A.3) plus explicit unknown."""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionRecommendation(StrEnum):
    """Recommended downstream disposition (SCR-4, Appendix A.3)."""

    NOTICE = "notice"
    VERIFY = "verify"
    MONITOR = "monitor"
    NONE = "none"


class RuleGroup(StrEnum):
    """Four rule groups from PRD Appendix A."""

    PAYMENT = "payment"
    DOMAIN = "domain"
    CONTENT = "content"
    INTELLIGENCE = "intelligence"


LEVEL_RANK: dict[RiskLevel, int] = {
    RiskLevel.UNKNOWN: -1,
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


class RuleDefinition(BaseModel):
    """Single YAML scoring rule definition (SCR-1)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=2, max_length=32)
    group: RuleGroup
    title: str = Field(min_length=1, max_length=256)
    applicable: str = Field(min_length=1, max_length=512)
    condition: str = Field(min_length=1, max_length=512)
    weight: int = Field(ge=1, le=100)
    explain: str = Field(min_length=1, max_length=512)


class OverrideRule(BaseModel):
    """Post-score override or whitelist suppression rule (SCR-4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=64)
    when: str = Field(min_length=1, max_length=512)
    min_level: RiskLevel | None = None
    status_override: str | None = None
    block_notice: bool = False
    description: str = ""


class RulesetConfig(BaseModel):
    """Complete versioned YAML risk scoring ruleset."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ruleset: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    description: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    levels: dict[RiskLevel, float] = Field(
        default_factory=lambda: {
            RiskLevel.LOW: 0.0,
            RiskLevel.MEDIUM: 25.0,
            RiskLevel.HIGH: 50.0,
            RiskLevel.CRITICAL: 75.0,
        }
    )
    rules: list[RuleDefinition] = Field(default_factory=list)
    overrides: list[OverrideRule] = Field(default_factory=list)


class EvaluatedFlag(BaseModel):
    """Per-flag evaluation outcome and plain-language explanation (SCR-3)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    group: RuleGroup
    title: str
    weight: int
    applicable: bool
    triggered: bool
    explanation: str


class ScoreBreakdown(BaseModel):
    """Structured score breakdown (SCR-2, SCR-3, FRD-B(h)/(j))."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    triggered_count: int = Field(ge=0)
    applicable_count: int = Field(ge=0)
    raw_percentage: float = Field(default=0.0, ge=0.0, le=100.0)
    weighted_score: int = Field(ge=0)
    applicable_weight_sum: int = Field(ge=0)
    percentage: float = Field(ge=0.0, le=100.0)
    level: RiskLevel
    insufficient_evidence: bool = False
    flags: list[EvaluatedFlag] = Field(default_factory=list)


class AssessmentScoreResult(BaseModel):
    """Complete reproducible assessment output (SCR-2..SCR-5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ruleset_name: str
    ruleset_version: str
    payment: ScoreBreakdown
    overall: ScoreBreakdown
    final_level: RiskLevel
    status: str
    recommended_action: ActionRecommendation
    notice_blocked: bool
    overrides_applied: list[str] = Field(default_factory=list)
    input_snapshot: dict[str, Any]
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
