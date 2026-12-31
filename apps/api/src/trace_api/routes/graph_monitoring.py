"""Graph exploration, Ad-Hoc lookup (W3), and Monitoring/Alert APIs (INF-6, MON-4, MON-6)."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from trace_worker_core.dispatch import enqueue
from trace_worker_core.monitoring import export_alerts_csv, export_alerts_xlsx

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client, require_policy
from trace_api.compliance import format_utc_z
from trace_api.db.models import Alert, Cluster, Edge, Indicator, Observation
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.services.ingest_service import _load_effective_whitelist, is_domain_whitelisted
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

    if (user.unit, user.district) not in {(center.unit, center.district), ("hq", "statewide")}:
        raise HTTPException(403, "Outside scope")
    src, dst = aliased(Indicator), aliased(Indicator)
    scope = (center.unit, center.district)
    scoped = (
        select(Edge)
        .join(src, Edge.src_indicator_id == src.id)
        .join(dst, Edge.dst_indicator_id == dst.id)
        .where(
            src.unit == scope[0],
            src.district == scope[1],
            dst.unit == scope[0],
            dst.district == scope[1],
        )
    )
    all_edges_by_id: dict[UUID, Edge] = {}
    relevant_ids = {center.id}
    frontier = {center.id}
    for _ in range(depth):
        if not frontier:
            break
        edges = (
            await session.scalars(
                scoped.where(
                    Edge.src_indicator_id.in_(frontier) | Edge.dst_indicator_id.in_(frontier)
                )
                .order_by(Edge.id)
                .limit(2000)
            )
        ).all()
        neighbours: set[UUID] = set()
        for edge in edges:
            all_edges_by_id[edge.id] = edge
            neighbours.update((edge.src_indicator_id, edge.dst_indicator_id))
        frontier = neighbours - relevant_ids
        relevant_ids.update(neighbours)
    all_edges = list(all_edges_by_id.values())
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

    node_rows = (
        (
            await session.execute(
                select(Indicator).where(
                    Indicator.id.in_(list(relevant_ids)),
                    Indicator.unit == scope[0],
                    Indicator.district == scope[1],
                )
            )
        )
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
        if cl is not None and (cl.unit, cl.district) == scope:
            cluster_summary = {
                "cluster_id": str(cl.id),
                "label": cl.label,
                "primary_category": cl.primary_category,
                "size": cl.size,
                "confidence": cl.confidence,
                "summary": cl.summary,
            }

    result = build_cytoscape_neighborhood(
        center_id=str(center.id),
        nodes_meta=nodes_meta,
        edges=edge_dicts,
        cluster_summary=cluster_summary,
        depth=depth,
    )

    reviews = {}
    if all_edges:
        rows = await session.execute(
            text("""SELECT version,decision,reviewer,rationale,decided_at
            FROM graph_review WHERE version=ANY(:versions)"""),
            {"versions": [e.review_version for e in all_edges]},
        )
        reviews = {r.version: dict(r._mapping) for r in rows}
    visible_ids = {e["data"]["id"] for e in result["elements"]["edges"]}
    hypotheses = []
    rejected = set()
    for edge in all_edges:
        if str(edge.id) not in visible_ids or edge.strength not in ("weak", "similarity"):
            continue
        decision = reviews.get(edge.review_version, {})
        if decision.get("decision") == "rejected":
            rejected.add(str(edge.id))
        hypotheses.append(
            {
                "id": str(edge.id),
                "version": str(edge.review_version),
                "src": nodes_meta[str(edge.src_indicator_id)]["canonical_value"],
                "dst": nodes_meta[str(edge.dst_indicator_id)]["canonical_value"],
                "reason": edge.edge_type,
                "confidence": edge.weight,
                "evidence_ref": edge.evidence_ref,
                "evidence_ids": [
                    *edge.evidence_ref.get("src_evidence_ids", []),
                    *edge.evidence_ref.get("dst_evidence_ids", []),
                ],
                "status": decision.get("decision", "pending"),
                "reviewer": decision.get("reviewer"),
                "rationale": decision.get("rationale"),
                "decided_at": decision.get("decided_at"),
            }
        )
    result["elements"]["edges"] = [
        e for e in result["elements"]["edges"] if e["data"]["id"] not in rejected
    ]
    result["stats"]["edge_count"] = len(result["elements"]["edges"])
    suppression = (
        (
            await session.execute(
                text("""SELECT suppressed_cdn_ip_edges,evaluated_at
        FROM graph_suppression WHERE unit=:unit AND district=:district"""),
                {"unit": scope[0], "district": scope[1]},
            )
        )
        .mappings()
        .first()
    )
    scoped_ids = list(relevant_ids)
    hist_obs_hit = (
        await session.execute(
            select(Observation.id)
            .where(
                Observation.indicator_id.in_(scoped_ids),
                Observation.observation_type == "historical_dns",
                func.jsonb_typeof(Observation.payload["historical_ips"]) == "array",
                Observation.payload["historical_ips"][0].astext != "",
            )
            .limit(1)
        )
    ).first()
    hist_sig_hit = (
        await session.execute(
            text(
                """SELECT 1 FROM workflow_operation
                WHERE indicator_id = ANY(:ids)
                AND jsonb_typeof(signals->'historical_ips') = 'array'
                AND signals->'historical_ips'->>0 <> ''
                LIMIT 1"""
            ),
            {"ids": scoped_ids},
        )
    ).first()
    historical_intel_available = bool(hist_obs_hit is not None or hist_sig_hit is not None)
    return {
        **result,
        "hypotheses": hypotheses,
        "suppression": dict(suppression) if suppression else None,
        "historical_intel_available": historical_intel_available,
        "historical_intel_status": "available" if historical_intel_available else "unavailable",
        "historical_intel_note": (
            "Historical DNS/IP observations are present for scoped indicators."
            if historical_intel_available
            else (
                "Historical DNS/IP intelligence is unavailable; "
                "absence of history does not imply absence of prior infrastructure links."
            )
        ),
        "disclaimer": (
            "Graph edges reflect technical infrastructure or content similarity only; "
            "a shared hosting or correlation link is not proof of common ownership."
        ),
    }


class GraphDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    version: UUID
    decision: Literal["approved", "rejected"]
    rationale: str = Field(min_length=5, max_length=1000)


@router.post("/graph/hypotheses/{edge_id}/decision")
async def decide_graph_hypothesis(
    edge_id: UUID,
    payload: GraphDecision,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    edge = await session.get(Edge, edge_id)
    if not edge:
        raise HTTPException(404, "Hypothesis unavailable")
    src = await session.get(Indicator, edge.src_indicator_id)
    dst = await session.get(Indicator, edge.dst_indicator_id)
    if not src or not dst or (src.unit, src.district) != (dst.unit, dst.district):
        raise HTTPException(404, "Hypothesis unavailable")
    scope = (src.unit, src.district)
    if (user.unit, user.district) not in {scope, ("hq", "statewide")}:
        raise HTTPException(404, "Hypothesis unavailable")
    if not await opa.check_allow(
        action="graph:review", user=user, resource={"unit": scope[0], "district": scope[1]}
    ):
        raise HTTPException(403, "Graph review denied")
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:scope,0))"),
        {"scope": f"{scope[0]}/{scope[1]}"},
    )
    edge = await session.get(Edge, edge_id, with_for_update=True, populate_existing=True)
    if (
        not edge
        or edge.review_version != payload.version
        or edge.strength not in ("weak", "similarity")
    ):
        raise HTTPException(409, "Hypothesis changed")
    row = await session.execute(
        text("""INSERT INTO graph_review
        (version,edge_id,unit,district,reviewer,decision,rationale,evidence_ref)
        VALUES (:version,:id,:unit,:district,:reviewer,:decision,:rationale,
          CAST(:evidence AS jsonb))
        ON CONFLICT (version) DO NOTHING RETURNING version"""),
        {
            "version": payload.version,
            "id": edge_id,
            "unit": scope[0],
            "district": scope[1],
            "reviewer": user.user_id,
            "decision": payload.decision,
            "rationale": payload.rationale,
            "evidence": json.dumps(edge.evidence_ref),
        },
    )
    if not row.scalar_one_or_none():
        raise HTTPException(409, "Hypothesis already reviewed")
    await session.commit()
    async with get_audit_sessionmaker()() as audit:
        await AuditService.append_event(
            audit,
            actor=user.user_id,
            action="graph:review",
            object_ref=f"edge:{edge_id}",
            details={"version": str(payload.version), "decision": payload.decision},
        )
    return {"id": str(edge_id), "version": str(payload.version), "status": payload.decision}


@router.post("/indicators/lookup", status_code=status.HTTP_202_ACCEPTED)
async def adhoc_indicator_lookup(
    payload: AdHocLookupRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("indicator:collect"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Ad-hoc lookup entering IndicatorWorkflow with provenance='manual' (W3)."""
    canonical = (
        canonicalize_indicator(payload.indicator_type, payload.value) or payload.value.strip()
    )
    suffixes, domains = await _load_effective_whitelist(session)
    whitelisted = (
        is_domain_whitelisted(canonical, suffixes=suffixes, domains=domains)
        if payload.indicator_type in (IndicatorType.DOMAIN, IndicatorType.URL)
        else False
    )
    if whitelisted:
        raise HTTPException(403, "Lookup target is whitelisted")
    ins = pg_insert(Indicator).values(
        id=uuid4(),
        indicator_type=payload.indicator_type.value,
        canonical_value=canonical,
        registry_status=RegistryStatus.NEW.value,
        is_whitelisted=False,
        unit=user.unit,
        district=user.district,
        complaint_count=1,
    )
    stmt = ins.on_conflict_do_update(
        index_elements=["indicator_type", "canonical_value"],
        set_={"last_seen_at": func.now()},
    ).returning(Indicator.id)
    ind_id = (await session.execute(stmt)).scalar_one()
    ind = await session.get(Indicator, ind_id)
    if not ind or (ind.unit, ind.district) != (user.unit, user.district) or ind.is_whitelisted:
        raise HTTPException(403, "Lookup outside authorized scope")
    if ind.indicator_type not in ("url", "domain") or payload.egress_profile not in (
        "in-mobile",
        "desktop",
        "enclave-default",
    ):
        raise HTTPException(422, "Unsupported collection target or profile")
    oid = await enqueue(session, ind_id, "manual", payload.egress_profile)
    await session.commit()
    wf_id = f"indicator-{oid}"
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
        "job_id": str(oid),
        "status": "queued",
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
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(limit)
    )
    if not (user.unit == "hq" and user.district == "statewide"):
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    if severity:
        stmt = stmt.where(Alert.severity == severity.lower())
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
            "created_at": format_utc_z(a.created_at),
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
    severity: str | None = None,
    unacked_only: bool = False,
) -> Response:
    """Export filtered monitoring alerts as CSV or XLSX (MON-6)."""
    import json

    stmt = (
        select(Alert, Indicator.unit, Indicator.district, Indicator.canonical_value)
        .join(Indicator, Alert.indicator_id == Indicator.id)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(5000)
    )
    if not (user.unit == "hq" and user.district == "statewide"):
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    if severity:
        stmt = stmt.where(Alert.severity == severity.lower())
    if unacked_only:
        stmt = stmt.where(Alert.acknowledged_by.is_(None))
    rows = [
        {
            "id": str(a.id),
            "indicator_id": str(a.indicator_id),
            "canonical_value": cv,
            "severity": a.severity,
            "title": a.title,
            "acknowledged_by": a.acknowledged_by or "",
            "created_at": format_utc_z(a.created_at) or "",
            "details": json.dumps(a.details or {}, sort_keys=True),
        }
        for a, _u, _d, cv in (await session.execute(stmt)).all()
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
