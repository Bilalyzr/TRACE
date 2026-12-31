"""Indicator Registry, Whitelist Management, and Lookalike Engine routes."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.auth import require_policy
from trace_api.compliance import resolve_investigation_binding
from trace_api.db.models import Assessment, Indicator, WhitelistEntry
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.services import (
    find_pg_trgm_lookalikes,
    mutate_whitelist,
    scan_watchlist_against_registry,
    seed_registry_from_bytes,
)
from trace_api.services.registry_service import (
    get_scoped_complaint_counts,
    indicator_scope_clause,
)
from trace_domain import UserPrincipal
from trace_extract import LookalikeEngine, inspect_homoglyphs

router = APIRouter(prefix="/v1", tags=["registry"])


class WhitelistMutateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=3, max_length=253)
    active: bool = True
    category: str = Field(default="curated", max_length=64)


class LookalikeCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=3, max_length=253)
    threshold: float = Field(default=78.0, ge=40.0, le=100.0)


@router.get("/indicators")
async def list_indicators(
    user: Annotated[UserPrincipal, Depends(require_policy("indicator:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    indicator_type: str | None = None,
    registry_status: str | None = None,
    risk_level: str | None = None,
    verification_status: str | None = None,
    cluster_id: UUID | None = None,
    district: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    sort_by: Annotated[str, Query(pattern="^(risk|confidence|age)$")] = "risk",
    q: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    """List indicators filtered and sorted for the Review Queue (HV-5)."""
    stmt = select(Indicator)
    is_hq = user.unit == "hq" and user.district == "statewide"
    if not is_hq:
        stmt = stmt.where(indicator_scope_clause(user.unit, user.district))
    if indicator_type:
        stmt = stmt.where(Indicator.indicator_type == indicator_type)
    if registry_status:
        stmt = stmt.where(Indicator.registry_status == registry_status)
    if cluster_id:
        stmt = stmt.where(Indicator.cluster_id == cluster_id)
    if district:
        stmt = stmt.where(Indicator.district == district)
    if date_from:
        stmt = stmt.where(Indicator.first_seen_at >= date_from)
    if date_to:
        stmt = stmt.where(Indicator.first_seen_at <= date_to)
    if q:
        stmt = stmt.where(Indicator.canonical_value.ilike(f"%{q}%"))

    inds = (
        (await session.execute(stmt.order_by(Indicator.first_seen_at.asc()).limit(1000)))
        .scalars()
        .all()
    )
    if not inds:
        return []

    ind_ids = [r.id for r in inds]
    scoped_counts: dict[UUID, int] = {}
    total_counts: dict[UUID, int] = {}
    if not is_hq:
        scoped_counts, total_counts = await get_scoped_complaint_counts(
            session, indicator_ids=ind_ids, unit=user.unit, district=user.district
        )
    ass_rows = (
        (
            await session.execute(
                select(Assessment)
                .where(Assessment.indicator_id.in_(ind_ids))
                .order_by(Assessment.created_at.desc(), Assessment.id.desc())
            )
        )
        .scalars()
        .all()
    )
    latest_ass: dict[UUID, Assessment] = {}
    for a in ass_rows:
        if a.indicator_id not in latest_ass:
            latest_ass[a.indicator_id] = a

    items: list[dict[str, object]] = []
    for r in inds:
        ass = latest_ass.get(r.id)
        binding = await resolve_investigation_binding(session, indicator=r, assessment=ass)
        rat = dict(ass.rationale or {}) if ass else {}
        overall_bd = dict(rat.get("overall") or {})
        insufficient = (
            ass is None
            or bool(binding.bound_capture and binding.bound_capture.failure_code)
            or bool(overall_bd.get("insufficient_evidence"))
            or (overall_bd.get("applicable_weight_sum") == 0)
        )
        lvl = "unknown" if insufficient else str(rat.get("final_level") or "low")
        vstatus = ass.verification_status if ass else "pending"
        score: float | None = None if insufficient or ass is None else float(ass.risk_score)
        cls_payload = dict(rat.get("classification") or {})
        conf_raw = cls_payload.get("confidence")
        ai_conf: float | None = None if (insufficient or conf_raw is None) else float(conf_raw)

        if risk_level and lvl.lower() != risk_level.lower():
            continue
        if verification_status and vstatus.lower() != verification_status.lower():
            continue

        effective_count = r.complaint_count
        shared_across_districts = False
        if not is_hq:
            sc_cnt = scoped_counts.get(r.id, 0)
            tot_cnt = total_counts.get(r.id, 0)
            if tot_cnt > 0:
                effective_count = sc_cnt
                shared_across_districts = tot_cnt > sc_cnt
            elif r.unit == user.unit and r.district == user.district:
                effective_count = r.complaint_count
            else:
                effective_count = 0

        items.append(
            {
                "id": str(r.id),
                "indicator_type": r.indicator_type,
                "canonical_value": r.canonical_value,
                "registry_status": r.registry_status,
                "is_whitelisted": r.is_whitelisted,
                "complaint_count": effective_count,
                "shared_across_districts": shared_across_districts,
                "admiralty_grade": r.admiralty_grade,
                "cluster_id": str(r.cluster_id) if r.cluster_id else None,
                "unit": r.unit,
                "district": r.district,
                "risk_score": score,
                "risk_level": lvl,
                "ai_confidence": ai_conf,
                "verification_status": vstatus,
                "bound_capture_id": (
                    str(binding.bound_capture.id) if binding.bound_capture else None
                ),
                "review_freshness": binding.review_freshness,
                "pending_reassessment": binding.pending_reassessment,
                "first_seen_at": r.first_seen_at.isoformat(),
                "last_seen_at": r.last_seen_at.isoformat(),
            }
        )

    def _num(val: object) -> float:
        return float(val) if isinstance(val, (int, float)) else 0.0

    if sort_by == "confidence":
        items.sort(key=lambda x: _num(x["ai_confidence"]), reverse=True)
    elif sort_by == "age":
        items.sort(key=lambda x: str(x["first_seen_at"]))
    else:
        items.sort(
            key=lambda x: (
                -_num(x["risk_score"]),
                -_num(x["ai_confidence"]),
                str(x["first_seen_at"]),
            )
        )
    return items[:limit]


@router.post("/registry/seed")
async def seed_registry(
    user: Annotated[UserPrincipal, Depends(require_policy("registry:seed"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    file: Annotated[UploadFile, File(...)],
) -> dict[str, int]:
    raw_bytes = await file.read()
    async with get_audit_sessionmaker()() as audit_session:
        return await seed_registry_from_bytes(
            session,
            raw_bytes=raw_bytes,
            filename=file.filename or "seed.csv",
            actor=user.user_id,
            unit=user.unit,
            district=user.district,
            audit_session=audit_session,
        )


@router.get("/whitelists")
async def list_whitelists(
    _user: Annotated[UserPrincipal, Depends(require_policy("whitelist:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> list[dict[str, object]]:
    rows = (
        (await session.execute(select(WhitelistEntry).order_by(WhitelistEntry.domain.asc())))
        .scalars()
        .all()
    )
    return [
        {
            "id": str(r.id),
            "domain": r.domain,
            "category": r.category,
            "source": r.source,
            "approved_by": r.approved_by,
            "active": r.active,
        }
        for r in rows
    ]


@router.post("/whitelists/mutate")
async def mutate_whitelist_endpoint(
    payload: WhitelistMutateRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("whitelist:mutate"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    try:
        async with get_audit_sessionmaker()() as audit_session:
            entry = await mutate_whitelist(
                session,
                domain=payload.domain,
                active=payload.active,
                category=payload.category,
                approved_by_supervisor=user.user_id,
                audit_session=audit_session,
            )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return {
        "id": str(entry.id),
        "domain": entry.domain,
        "active": entry.active,
        "approved_by": entry.approved_by,
    }


@router.post("/lookalikes/check")
async def check_lookalike_domain(
    payload: LookalikeCheckRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("lookalike:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    engine = LookalikeEngine()
    homo = inspect_homoglyphs(payload.domain)
    watchlist_matches = engine.check_domain(payload.domain, threshold=payload.threshold)
    db_fuzzy = await find_pg_trgm_lookalikes(
        session,
        domain=payload.domain,
        unit=user.unit,
        district=user.district,
    )
    return {
        "domain": payload.domain,
        "homoglyph": {
            "decoded_idn": homo.decoded_idn,
            "skeleton": homo.skeleton,
            "is_confusable": homo.is_confusable,
        },
        "watchlist_matches": [
            {
                "target_brand": m.target_brand,
                "target_domain": m.target_domain,
                "similarity_score": m.similarity_score,
                "signals": list(m.signals),
            }
            for m in watchlist_matches
        ],
        "registry_fuzzy_matches": db_fuzzy,
    }


@router.post("/lookalikes/scan-watchlist")
async def run_watchlist_scan(
    user: Annotated[UserPrincipal, Depends(require_policy("lookalike:scan"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    return await scan_watchlist_against_registry(
        session, actor=user.user_id, unit=user.unit, district=user.district
    )
