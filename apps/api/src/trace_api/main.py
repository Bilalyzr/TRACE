"""FastAPI entrypoint for TRACE Core Zone API."""

from __future__ import annotations

from fastapi import FastAPI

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
    application.include_router(audit_router)
    application.include_router(cases_router)
    application.include_router(evidence_router)
    application.include_router(ingest_router)
    application.include_router(registry_router)
    application.include_router(models_router)
    application.include_router(mentions_router)
    application.include_router(scoring_router)
    application.include_router(graph_monitoring_router)
    application.include_router(verification_notices_router)
    application.include_router(exports_config_router)
    return application


app = create_app()
