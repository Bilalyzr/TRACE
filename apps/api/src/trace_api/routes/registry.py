"""Indicator Registry, Whitelist Management, and Lookalike Engine routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.auth import require_policy
from trace_api.db.models import Indicator, WhitelistEntry
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.services import (
    find_pg_trgm_lookalikes,
    mutate_whitelist,
    scan_watchlist_against_registry,
    seed_registry_from_bytes,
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
    _user: Annotated[UserPrincipal, Depends(require_policy("indicator:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    indicator_type: str | None = None,
    registry_status: str | None = None,
    q: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    stmt = select(Indicator).order_by(Indicator.last_seen_at.desc()).limit(limit)
    if indicator_type:
        stmt = stmt.where(Indicator.indicator_type == indicator_type)
    if registry_status:
        stmt = stmt.where(Indicator.registry_status == registry_status)
    if q:
        stmt = stmt.where(Indicator.canonical_value.ilike(f"%{q}%"))
    rows = (await session.execute(stmt)).scalars().all()
    return [
        {
            "id": str(r.id),
            "indicator_type": r.indicator_type,
            "canonical_value": r.canonical_value,
            "registry_status": r.registry_status,
            "is_whitelisted": r.is_whitelisted,
            "complaint_count": r.complaint_count,
            "admiralty_grade": r.admiralty_grade,
        }
        for r in rows
    ]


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
    _user: Annotated[UserPrincipal, Depends(require_policy("lookalike:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    engine = LookalikeEngine()
    homo = inspect_homoglyphs(payload.domain)
    watchlist_matches = engine.check_domain(payload.domain, threshold=payload.threshold)
    db_fuzzy = await find_pg_trgm_lookalikes(session, domain=payload.domain)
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
    return await scan_watchlist_against_registry(session, actor=user.user_id)
