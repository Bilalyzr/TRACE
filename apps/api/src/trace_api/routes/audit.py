"""Tamper-evident audit log and chain-verification API endpoints."""

from __future__ import annotations

from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit import AuditService, build_daily_anchor_report
from trace_api.auth import require_policy
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_domain import AuditChainVerifyResult, AuditEventRecord, DailyAnchorReport, UserPrincipal

router = APIRouter(prefix="/v1/audit", tags=["audit"])


async def _get_audit_read_session() -> AsyncSession:
    async with get_audit_sessionmaker()() as session:
        return session


@router.get("", response_model=list[AuditEventRecord])
async def list_audit_events(
    _user: Annotated[UserPrincipal, Depends(require_policy("audit:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    actor: str | None = None,
    action: str | None = None,
) -> list[AuditEventRecord]:
    async with get_audit_sessionmaker()() as session:
        return await AuditService.list_events(
            session, limit=limit, offset=offset, actor=actor, action=action
        )


@router.get("/verify-chain", response_model=AuditChainVerifyResult)
async def verify_audit_chain(
    _user: Annotated[UserPrincipal, Depends(require_policy("audit:verify_chain"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> AuditChainVerifyResult:
    return await AuditService.verify_chain(session)


@router.get("/daily-anchor", response_model=DailyAnchorReport)
async def get_daily_anchor(
    _user: Annotated[UserPrincipal, Depends(require_policy("audit:verify_chain"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    anchor_date: date | None = None,
) -> DailyAnchorReport:
    return await build_daily_anchor_report(session, anchor_date=anchor_date)
