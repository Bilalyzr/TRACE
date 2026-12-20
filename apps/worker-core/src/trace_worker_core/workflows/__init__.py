"""TRACE Temporal Workflows package (Sec 8.2, W1-W3, MON-2)."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from trace_worker_core.workflows.activities import (
        CoreWorkflowActivities,
        InMemoryGraphState,
    )
    from trace_worker_core.workflows.models import (
        BatchIngestInput,
        BatchIngestResult,
        CaptureOutcome,
        ClassificationSummary,
        ContentKitOutcome,
        EnrichmentOutcome,
        GraphUpdateOutcome,
        HumanVerificationSignal,
        IndicatorWorkflowInput,
        IndicatorWorkflowResult,
        MonitorPlannerResult,
        NoticeWorkflowInput,
        NoticeWorkflowResult,
        PaymentOutcome,
        RegistryResolution,
        ScoreSummary,
        ThreatIntelOutcome,
    )
    from trace_worker_core.workflows.worker import TASK_QUEUE, run_temporal_worker
    from trace_worker_core.workflows.workflows import (
        BatchIngestWorkflow,
        IndicatorWorkflow,
        MonitorPlannerWorkflow,
        NoticeWorkflow,
    )

_EXPORTS: dict[str, tuple[str, str]] = {
    "CoreWorkflowActivities": (
        "trace_worker_core.workflows.activities",
        "CoreWorkflowActivities",
    ),
    "InMemoryGraphState": ("trace_worker_core.workflows.activities", "InMemoryGraphState"),
    "TASK_QUEUE": ("trace_worker_core.workflows.worker", "TASK_QUEUE"),
    "run_temporal_worker": ("trace_worker_core.workflows.worker", "run_temporal_worker"),
    "BatchIngestWorkflow": ("trace_worker_core.workflows.workflows", "BatchIngestWorkflow"),
    "IndicatorWorkflow": ("trace_worker_core.workflows.workflows", "IndicatorWorkflow"),
    "MonitorPlannerWorkflow": (
        "trace_worker_core.workflows.workflows",
        "MonitorPlannerWorkflow",
    ),
    "NoticeWorkflow": ("trace_worker_core.workflows.workflows", "NoticeWorkflow"),
    "BatchIngestInput": ("trace_worker_core.workflows.models", "BatchIngestInput"),
    "BatchIngestResult": ("trace_worker_core.workflows.models", "BatchIngestResult"),
    "CaptureOutcome": ("trace_worker_core.workflows.models", "CaptureOutcome"),
    "ClassificationSummary": ("trace_worker_core.workflows.models", "ClassificationSummary"),
    "ContentKitOutcome": ("trace_worker_core.workflows.models", "ContentKitOutcome"),
    "EnrichmentOutcome": ("trace_worker_core.workflows.models", "EnrichmentOutcome"),
    "GraphUpdateOutcome": ("trace_worker_core.workflows.models", "GraphUpdateOutcome"),
    "HumanVerificationSignal": ("trace_worker_core.workflows.models", "HumanVerificationSignal"),
    "IndicatorWorkflowInput": ("trace_worker_core.workflows.models", "IndicatorWorkflowInput"),
    "IndicatorWorkflowResult": ("trace_worker_core.workflows.models", "IndicatorWorkflowResult"),
    "MonitorPlannerResult": ("trace_worker_core.workflows.models", "MonitorPlannerResult"),
    "NoticeWorkflowInput": ("trace_worker_core.workflows.models", "NoticeWorkflowInput"),
    "NoticeWorkflowResult": ("trace_worker_core.workflows.models", "NoticeWorkflowResult"),
    "PaymentOutcome": ("trace_worker_core.workflows.models", "PaymentOutcome"),
    "RegistryResolution": ("trace_worker_core.workflows.models", "RegistryResolution"),
    "ScoreSummary": ("trace_worker_core.workflows.models", "ScoreSummary"),
    "ThreatIntelOutcome": ("trace_worker_core.workflows.models", "ThreatIntelOutcome"),
}


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        mod_path, attr = _EXPORTS[name]
        return getattr(import_module(mod_path), attr)
    raise AttributeError(f"module 'trace_worker_core.workflows' has no attribute {name!r}")


__all__ = [
    "TASK_QUEUE",
    "BatchIngestInput",
    "BatchIngestResult",
    "BatchIngestWorkflow",
    "CaptureOutcome",
    "ClassificationSummary",
    "ContentKitOutcome",
    "CoreWorkflowActivities",
    "EnrichmentOutcome",
    "GraphUpdateOutcome",
    "HumanVerificationSignal",
    "InMemoryGraphState",
    "IndicatorWorkflow",
    "IndicatorWorkflowInput",
    "IndicatorWorkflowResult",
    "MonitorPlannerResult",
    "MonitorPlannerWorkflow",
    "NoticeWorkflow",
    "NoticeWorkflowInput",
    "NoticeWorkflowResult",
    "PaymentOutcome",
    "RegistryResolution",
    "ScoreSummary",
    "ThreatIntelOutcome",
    "run_temporal_worker",
]
