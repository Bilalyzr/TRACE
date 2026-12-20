"""TRACE Core Zone Temporal worker & batch ingestion package."""

from trace_worker_core.content import analyze_content_and_kit
from trace_worker_core.ingest import (
    MAX_INGEST_BYTES,
    ParsedComplaintRow,
    PreparedBatch,
    RowRejection,
    format_rejection_report_csv,
    prepare_ingest_batch,
)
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

__version__ = "0.1.0"

__all__ = [
    "MAX_INGEST_BYTES",
    "MappingProfile",
    "ParsedComplaintRow",
    "PreparedBatch",
    "ProfileMatch",
    "RowRejection",
    "__version__",
    "analyze_content_and_kit",
    "analyze_payment",
    "compute_schema_fingerprint",
    "format_rejection_report_csv",
    "is_watch_folder_enabled",
    "load_mapping_profiles",
    "match_mapping_profile",
    "poll_watch_folder_once",
    "prepare_ingest_batch",
    "read_tabular_sheets",
]
