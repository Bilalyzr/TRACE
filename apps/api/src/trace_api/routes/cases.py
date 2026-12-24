"""OPA-protected case scoping and four-eyes notice approval endpoints."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client, require_recent_auth
from trace_api.db.models import Assessment, Complaint, Indicator
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.services.ingest_service import _load_effective_whitelist, is_domain_whitelisted
from trace_domain import UserPrincipal

router = APIRouter(prefix="/v1", tags=["governance"])


@router.get("/cases/{unit}/{district}")
async def list_scoped_cases(
    unit: str,
    district: str,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    allowed = await opa.check_allow(
        action="case:read",
        user=user,
        resource={"unit": unit, "district": district},
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OPA policy denied scoped case read",
        )
    rows = (
        await session.execute(
            select(Complaint.id, Complaint.external_ref, Complaint.fraud_category)
            .where(Complaint.unit == unit, Complaint.district == district)
            .limit(50)
        )
    ).all()
    return {
        "unit": unit,
        "district": district,
        "items": [
            {"id": str(r.id), "external_ref": r.external_ref, "fraud_category": r.fraud_category}
            for r in rows
        ],
    }


@router.post("/notices/{assessment_id}/approve")
async def approve_notice_draft(
    assessment_id: UUID,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    assessment = (
        await session.execute(select(Assessment).where(Assessment.id == assessment_id))
    ).scalar_one_or_none()
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    if assessment.verification_status != "confirmed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Notice approval requires confirmed verification status",
        )

    ind = await session.get(Indicator, assessment.indicator_id)
    effective_conflict = bool(assessment.whitelisted_conflict or (ind and ind.is_whitelisted))
    if not effective_conflict and ind is not None:
        suffixes, domains = await _load_effective_whitelist(session)
        effective_conflict = is_domain_whitelisted(
            ind.canonical_value, suffixes=suffixes, domains=domains
        )

    allowed = await opa.check_allow(
        action="notice:approve",
        user=user,
        resource={
            "unit": assessment.unit,
            "district": assessment.district,
            "verified_by": assessment.verified_by or "",
            "whitelisted_conflict": effective_conflict,
        },
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OPA policy denied notice approval (four-eyes / scope / whitelist check)",
        )

    async with get_audit_sessionmaker()() as audit_session:
        await AuditService.append_event(
            audit_session,
            actor=user.user_id,
            action="notice:approve",
            object_ref=f"assessment:{assessment.id}",
            details={
                "verified_by": assessment.verified_by,
                "unit": assessment.unit,
                "district": assessment.district,
            },
            model_version=assessment.model_version,
            prompt_template_hash=assessment.prompt_template_hash,
            ruleset_version=assessment.ruleset_version,
        )

    return {
        "status": "approved_draft",
        "assessment_id": str(assessment.id),
        "approved_by": user.user_id,
    }
