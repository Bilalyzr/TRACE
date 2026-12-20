"""TRACE Core API routers."""

from trace_api.routes.audit import router as audit_router
from trace_api.routes.cases import router as cases_router
from trace_api.routes.evidence import router as evidence_router
from trace_api.routes.exports_config import router as exports_config_router
from trace_api.routes.graph_monitoring import router as graph_monitoring_router
from trace_api.routes.health import router as health_router
from trace_api.routes.ingest import router as ingest_router
from trace_api.routes.mentions import router as mentions_router
from trace_api.routes.models import router as models_router
from trace_api.routes.registry import router as registry_router
from trace_api.routes.scoring import router as scoring_router
from trace_api.routes.verification_notices import router as verification_notices_router

__all__ = [
    "audit_router",
    "cases_router",
    "evidence_router",
    "exports_config_router",
    "graph_monitoring_router",
    "health_router",
    "ingest_router",
    "mentions_router",
    "models_router",
    "registry_router",
    "scoring_router",
    "verification_notices_router",
]
