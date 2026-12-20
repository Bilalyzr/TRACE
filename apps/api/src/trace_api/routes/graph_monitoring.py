"""Graph exploration, Ad-Hoc lookup (W3), and Monitoring/Alert APIs (INF-6, MON-4, MON-6)."""

from __future__ import annotations

import os
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core.monitoring import export_alerts_csv, export_alerts_xlsx
from trace_worker_core.workflows import TASK_QUEUE, IndicatorWorkflow, IndicatorWorkflowInput

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client, require_policy
from trace_api.db.models import Alert, Cluster, Edge, Indicator
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_domain import IndicatorType, RegistryStatus, UserPrincipal
from trace_extract import canonicalize_indicator
from trace_graph import build_cytoscape_neighborhood

router = APIRouter(prefix="/v1", tags=["graph-monitoring"])


class AdHocLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=2, max_length=2048)
    indicator_type: IndicatorType = IndicatorType.URL
    egress_profile: str = Field(default="in-mobile", min_length=1, max_length=32)


@router.get("/indicators/{indicator_id}/graph")
async def get_indicator_graph(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    depth: Annotated[int, Query(ge=1, le=4)] = 2,
) -> dict[str, Any]:
    """Return Cytoscape-compatible graph neighbours and cluster summary (INF-6)."""
    center = (
        await session.execute(select(Indicator).where(Indicator.id == indicator_id))
    ).scalar_one_or_none()
    if center is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found")

    if not await opa.check_allow(
        action="indicator:read",
        user=user,
        resource={"unit": center.unit, "district": center.district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    all_edges = (await session.execute(select(Edge).limit(2000))).scalars().all()
    edge_dicts = [
        {
            "id": str(e.id),
            "src_indicator_id": str(e.src_indicator_id),
            "dst_indicator_id": str(e.dst_indicator_id),
            "edge_type": e.edge_type,
            "strength": e.strength,
            "weight": e.weight,
            "evidence_ref": e.evidence_ref,
        }
        for e in all_edges
    ]

    relevant_ids: set[UUID] = {center.id}
    for e in all_edges:
        if e.src_indicator_id == center.id or e.dst_indicator_id == center.id:
            relevant_ids.add(e.src_indicator_id)
            relevant_ids.add(e.dst_indicator_id)
    if depth > 1:
        for e in all_edges:
            if e.src_indicator_id in relevant_ids or e.dst_indicator_id in relevant_ids:
                relevant_ids.add(e.src_indicator_id)
                relevant_ids.add(e.dst_indicator_id)

    node_rows = (
        (await session.execute(select(Indicator).where(Indicator.id.in_(list(relevant_ids)))))
        .scalars()
        .all()
    )
    nodes_meta = {
        str(n.id): {
            "canonical_value": n.canonical_value,
            "indicator_type": n.indicator_type,
            "registry_status": n.registry_status,
            "cluster_id": str(n.cluster_id) if n.cluster_id else None,
        }
        for n in node_rows
    }

    cluster_summary: dict[str, Any] | None = None
    if center.cluster_id is not None:
        cl = (
            await session.execute(select(Cluster).where(Cluster.id == center.cluster_id))
        ).scalar_one_or_none()
        if cl is not None:
            cluster_summary = {
                "cluster_id": str(cl.id),
                "label": cl.label,
                "primary_category": cl.primary_category,
                "size": cl.size,
                "confidence": cl.confidence,
                "summary": cl.summary,
            }

    return build_cytoscape_neighborhood(
        center_id=str(center.id),
        nodes_meta=nodes_meta,
        edges=edge_dicts,
        cluster_summary=cluster_summary,
        depth=depth,
    )


@router.post("/indicators/lookup", status_code=status.HTTP_202_ACCEPTED)
async def adhoc_indicator_lookup(
    payload: AdHocLookupRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("indicator:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Ad-hoc lookup entering IndicatorWorkflow with provenance='manual' (W3)."""
    canonical = (
        canonicalize_indicator(payload.indicator_type, payload.value) or payload.value.strip()
    )
    ins = pg_insert(Indicator).values(
        id=uuid4(),
        indicator_type=payload.indicator_type.value,
        canonical_value=canonical,
        registry_status=RegistryStatus.NEW.value,
        unit=user.unit,
        district=user.district,
        complaint_count=1,
    )
    stmt = ins.on_conflict_do_update(
        index_elements=["indicator_type", "canonical_value"],
        set_={"last_seen_at": func.now()},
    ).returning(Indicator.id)
    ind_id = (await session.execute(stmt)).scalar_one()
    await session.commit()

    wf_id = f"manual-lookup-{ind_id}"
    dispatched = False
    temporal_addr = os.environ.get("TRACE_TEMPORAL_ADDR", "temporal:7233")
    if os.environ.get("TRACE_ENABLE_TEMPORAL_DISPATCH", "0") == "1":
        try:
            from temporalio.client import Client

            client = await Client.connect(temporal_addr)
            await client.start_workflow(
                IndicatorWorkflow.run,
                IndicatorWorkflowInput(
                    indicator_id=str(ind_id),
                    url_or_value=canonical,
                    indicator_type=payload.indicator_type.value,
                    provenance="manual",
                    egress_profile=payload.egress_profile,
                    unit=user.unit,
                    district=user.district,
                ),
                id=wf_id,
                task_queue=TASK_QUEUE,
            )
            dispatched = True
        except Exception:
            dispatched = False

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="indicator:lookup_manual",
            object_ref=f"indicator:{ind_id}",
            details={
                "canonical_value": canonical,
                "provenance": "manual",
                "dispatched": dispatched,
            },
        )
    return {
        "indicator_id": str(ind_id),
        "canonical_value": canonical,
        "provenance": "manual",
        "workflow_id": wf_id,
        "temporal_dispatched": dispatched,
    }


@router.get("/alerts")
async def list_alerts(
    user: Annotated[UserPrincipal, Depends(require_policy("alert:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    severity: str | None = None,
    unacked_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    """List monitoring alerts scoped by user unit/district (MON-4)."""
    stmt = (
        select(Alert, Indicator.unit, Indicator.district, Indicator.canonical_value)
        .join(Indicator, Alert.indicator_id == Indicator.id)
        .order_by(Alert.created_at.desc())
        .limit(limit)
    )
    if not (user.unit == "hq" and user.district == "statewide"):
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if unacked_only:
        stmt = stmt.where(Alert.acknowledged_by.is_(None))

    rows = (await session.execute(stmt)).all()
    return [
        {
            "id": str(a.id),
            "indicator_id": str(a.indicator_id),
            "canonical_value": val,
            "severity": a.severity,
            "title": a.title,
            "details": a.details,
            "acknowledged_by": a.acknowledged_by,
            "created_at": a.created_at.isoformat(),
        }
        for a, _u, _d, val in rows
    ]


@router.post("/alerts/{alert_id}/ack")
async def acknowledge_alert(
    alert_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Acknowledge a monitoring alert with OPA ABAC & audit logging (MON-4)."""
    row = (
        await session.execute(
            select(Alert, Indicator.unit, Indicator.district)
            .join(Indicator, Alert.indicator_id == Indicator.id)
            .where(Alert.id == alert_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert, unit, district = row

    if not await opa.check_allow(
        action="alert:ack", user=user, resource={"unit": unit, "district": district}
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    alert.acknowledged_by = user.user_id
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="alert:ack",
            object_ref=f"alert:{alert.id}",
            details={"indicator_id": str(alert.indicator_id), "severity": alert.severity},
        )
    return {
        "id": str(alert.id),
        "acknowledged_by": alert.acknowledged_by,
    }


@router.get("/alerts/export")
async def export_monitoring_alerts(
    user: Annotated[UserPrincipal, Depends(require_policy("alert:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    format: Annotated[str, Query(pattern="^(csv|xlsx)$")] = "csv",
) -> Response:
    """Export monitoring alerts as CSV or XLSX (MON-6)."""
    stmt = (
        select(Alert, Indicator.unit, Indicator.district)
        .join(Indicator, Alert.indicator_id == Indicator.id)
        .order_by(Alert.created_at.desc())
        .limit(5000)
    )
    if not (user.unit == "hq" and user.district == "statewide"):
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    rows = [
        {
            "id": str(a.id),
            "indicator_id": str(a.indicator_id),
            "severity": a.severity,
            "title": a.title,
            "acknowledged_by": a.acknowledged_by or "",
            "created_at": a.created_at.isoformat(),
            "details": a.details,
        }
        for a, _u, _d in (await session.execute(stmt)).all()
    ]
    if format == "xlsx":
        return Response(
            content=export_alerts_xlsx(rows),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="monitoring_alerts.xlsx"'},
        )
    return Response(
        content=export_alerts_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="monitoring_alerts.csv"'},
    )
