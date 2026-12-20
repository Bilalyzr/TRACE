"""TRACE YAML rule DSL, deterministic risk scoring engine, dry-run & calibration."""

from trace_scoring.calibration import (
    DryRunItemDelta,
    DryRunSummary,
    dry_run_ruleset,
    generate_calibration_report,
)
from trace_scoring.dsl import RuleExpressionError, compile_expression, evaluate_expression
from trace_scoring.engine import (
    RiskScoringEngine,
    default_ruleset_path,
    load_ruleset,
    parse_ruleset_yaml,
)
from trace_scoring.models import (
    ActionRecommendation,
    AssessmentScoreResult,
    EvaluatedFlag,
    OverrideRule,
    RiskLevel,
    RuleDefinition,
    RuleGroup,
    RulesetConfig,
    ScoreBreakdown,
)

__version__ = "0.1.0"

__all__ = [
    "ActionRecommendation",
    "AssessmentScoreResult",
    "DryRunItemDelta",
    "DryRunSummary",
    "EvaluatedFlag",
    "OverrideRule",
    "RiskLevel",
    "RiskScoringEngine",
    "RuleDefinition",
    "RuleExpressionError",
    "RuleGroup",
    "RulesetConfig",
    "ScoreBreakdown",
    "__version__",
    "compile_expression",
    "default_ruleset_path",
    "dry_run_ruleset",
    "evaluate_expression",
    "generate_calibration_report",
    "load_ruleset",
    "parse_ruleset_yaml",
]
