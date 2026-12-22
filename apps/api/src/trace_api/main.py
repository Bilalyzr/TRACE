"""FastAPI entrypoint for TRACE Core Zone API."""

from __future__ import annotations

from fastapi import Depends, FastAPI

from trace_api.auth.opa import require_policy
from trace_api.routes import (
    audit_router,
    cases_router,
    evidence_router,
    exports_config_router,
    graph_monitoring_router,
    health_router,
    ingest_router,
    mentions_router,
    models_router,
    registry_router,
    scoring_router,
    verification_notices_router,
)


def create_app() -> FastAPI:
    application = FastAPI(
        title="TRACE Core API",
        version="0.1.0",
        description="Fraud Infrastructure Intelligence Platform — Core Zone API",
    )
    application.include_router(health_router)
    application.include_router(audit_router, dependencies=[Depends(require_policy("api:access"))])
    application.include_router(cases_router, dependencies=[Depends(require_policy("api:access"))])
    application.include_router(
        evidence_router, dependencies=[Depends(require_policy("api:access"))]
    )
    application.include_router(ingest_router, dependencies=[Depends(require_policy("api:access"))])
    application.include_router(
        registry_router, dependencies=[Depends(require_policy("api:access"))]
    )
    application.include_router(models_router, dependencies=[Depends(require_policy("api:access"))])
    application.include_router(
        mentions_router, dependencies=[Depends(require_policy("api:access"))]
    )
    application.include_router(scoring_router, dependencies=[Depends(require_policy("api:access"))])
    application.include_router(
        graph_monitoring_router, dependencies=[Depends(require_policy("api:access"))]
    )
    application.include_router(
        verification_notices_router, dependencies=[Depends(require_policy("api:access"))]
    )
    application.include_router(
        exports_config_router, dependencies=[Depends(require_policy("api:access"))]
    )
    return application


app = create_app()
