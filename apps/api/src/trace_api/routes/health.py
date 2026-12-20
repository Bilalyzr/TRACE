"""Health and Prometheus metrics endpoints."""

from __future__ import annotations

import httpx
from fastapi import APIRouter, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from sqlalchemy import text

from trace_api.config import get_settings
from trace_api.db.session import get_app_sessionmaker

router = APIRouter(tags=["observability"])

HTTP_REQUESTS_TOTAL = Counter(
    "trace_api_health_checks_total",
    "Total health checks served by TRACE Core API",
)


@router.get("/healthz")
@router.get("/v1/health")
async def health() -> dict[str, str]:
    HTTP_REQUESTS_TOTAL.inc()
    db_status = "ok"
    opa_status = "ok"

    try:
        async with get_app_sessionmaker()() as session:
            await session.execute(text("SELECT 1"))
    except Exception:
        db_status = "unavailable"

    try:
        opa_health_url = get_settings().opa_url.split("/v1/", 1)[0] + "/health"
        async with httpx.AsyncClient(timeout=1.5) as client:
            resp = await client.get(opa_health_url)
            if resp.status_code != 200:
                opa_status = "degraded"
    except httpx.HTTPError:
        opa_status = "unavailable"

    overall = "ok" if db_status == "ok" and opa_status == "ok" else "degraded"
    return {"status": overall, "zone": "core", "db": db_status, "opa": opa_status}


@router.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
