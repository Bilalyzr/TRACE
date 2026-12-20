"""TRACE Core Zone Temporal worker & batch ingestion package."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

__version__ = "0.1.0"

if TYPE_CHECKING:
    from trace_worker_core.content import analyze_content_and_kit
    from trace_worker_core.ingest import (
        MAX_INGEST_BYTES,
        ParsedComplaintRow,
        PreparedBatch,
        RowRejection,
        format_rejection_report_csv,
        prepare_ingest_batch,
    )
    from trace_worker_core.monitoring import compute_monitor_diff, tier_schedule_for_level
    from trace_worker_core.payment import analyze_payment
    from trace_worker_core.profiles import (
        MappingProfile,
        ProfileMatch,
        compute_schema_fingerprint,
        load_mapping_profiles,
        match_mapping_profile,
        read_tabular_sheets,
    )
    from trace_worker_core.watcher import is_watch_folder_enabled, poll_watch_folder_once
    from trace_worker_core.workflows import (
        BatchIngestWorkflow,
        IndicatorWorkflow,
        MonitorPlannerWorkflow,
    )

_EXPORTS: dict[str, tuple[str, str]] = {
    "analyze_content_and_kit": ("trace_worker_core.content", "analyze_content_and_kit"),
    "analyze_payment": ("trace_worker_core.payment", "analyze_payment"),
    "compute_monitor_diff": ("trace_worker_core.monitoring", "compute_monitor_diff"),
    "tier_schedule_for_level": ("trace_worker_core.monitoring", "tier_schedule_for_level"),
    "MAX_INGEST_BYTES": ("trace_worker_core.ingest", "MAX_INGEST_BYTES"),
    "ParsedComplaintRow": ("trace_worker_core.ingest", "ParsedComplaintRow"),
    "PreparedBatch": ("trace_worker_core.ingest", "PreparedBatch"),
    "RowRejection": ("trace_worker_core.ingest", "RowRejection"),
    "format_rejection_report_csv": (
        "trace_worker_core.ingest",
        "format_rejection_report_csv",
    ),
    "prepare_ingest_batch": ("trace_worker_core.ingest", "prepare_ingest_batch"),
    "MappingProfile": ("trace_worker_core.profiles", "MappingProfile"),
    "ProfileMatch": ("trace_worker_core.profiles", "ProfileMatch"),
    "compute_schema_fingerprint": (
        "trace_worker_core.profiles",
        "compute_schema_fingerprint",
    ),
    "load_mapping_profiles": ("trace_worker_core.profiles", "load_mapping_profiles"),
    "match_mapping_profile": ("trace_worker_core.profiles", "match_mapping_profile"),
    "read_tabular_sheets": ("trace_worker_core.profiles", "read_tabular_sheets"),
    "is_watch_folder_enabled": ("trace_worker_core.watcher", "is_watch_folder_enabled"),
    "poll_watch_folder_once": ("trace_worker_core.watcher", "poll_watch_folder_once"),
    "BatchIngestWorkflow": ("trace_worker_core.workflows", "BatchIngestWorkflow"),
    "IndicatorWorkflow": ("trace_worker_core.workflows", "IndicatorWorkflow"),
    "MonitorPlannerWorkflow": ("trace_worker_core.workflows", "MonitorPlannerWorkflow"),
}


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        mod_path, attr = _EXPORTS[name]
        return getattr(import_module(mod_path), attr)
    raise AttributeError(f"module 'trace_worker_core' has no attribute {name!r}")


__all__ = [
    "MAX_INGEST_BYTES",
    "BatchIngestWorkflow",
    "IndicatorWorkflow",
    "MappingProfile",
    "MonitorPlannerWorkflow",
    "ParsedComplaintRow",
    "PreparedBatch",
    "ProfileMatch",
    "RowRejection",
    "__version__",
    "analyze_content_and_kit",
    "analyze_payment",
    "compute_monitor_diff",
    "compute_schema_fingerprint",
    "format_rejection_report_csv",
    "is_watch_folder_enabled",
    "load_mapping_profiles",
    "match_mapping_profile",
    "poll_watch_folder_once",
    "prepare_ingest_batch",
    "read_tabular_sheets",
    "tier_schedule_for_level",
]
