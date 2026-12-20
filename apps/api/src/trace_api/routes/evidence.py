"""Evidence verification, chain-of-custody read/export, and legal hold routes (EVD-1..EVD-6)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client
from trace_api.db.models import Artifact, Capture, Indicator
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_domain import UserPrincipal
from trace_evidence import (
    CaptureManifest,
    ManifestVerificationResult,
    WORMStore,
    verify_manifest_and_artefacts,
)

router = APIRouter(prefix="/v1/evidence", tags=["evidence"])


class LegalHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    legal_hold: bool
    retention_days: int = Field(default=365, ge=1, le=3650)


async def _load_capture_scope(
    session: AsyncSession, capture_id: UUID
) -> tuple[Capture, dict[str, str]]:
    row = (
        await session.execute(
            select(Capture, Indicator.unit, Indicator.district)
            .join(Indicator, Capture.indicator_id == Indicator.id)
            .where(Capture.id == capture_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Capture not found")
    capture, unit, district = row
    return capture, {"unit": str(unit), "district": str(district)}


def _load_manifest_for_capture(
    artifacts: list[Artifact], store: WORMStore
) -> CaptureManifest | None:
    for art in artifacts:
        if art.artifact_type == "manifest":
            raw = store.read_verified(art.storage_uri, art.sha256)
            return CaptureManifest.model_validate_json(raw)
    return None


@router.get("/{capture_id}/verify", response_model=ManifestVerificationResult)
async def verify_capture_evidence(
    capture_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> ManifestVerificationResult:
    """Recompute SHA-256 of every stored artefact and verify manifest Ed25519 signature (EVD-3)."""
    capture, scope = await _load_capture_scope(session, capture_id)
    if not await opa.check_allow(action="evidence:read", user=user, resource=scope):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    artifacts = list(
        (await session.execute(select(Artifact).where(Artifact.capture_id == capture.id))).scalars()
    )
    store = WORMStore()
    manifest_art = next((a for a in artifacts if a.artifact_type == "manifest"), None)
    if manifest_art is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Capture manifest not found"
        )

    try:
        manifest_raw = store.read_verified(manifest_art.storage_uri, manifest_art.sha256)
        manifest = CaptureManifest.model_validate_json(manifest_raw)
        result = verify_manifest_and_artefacts(manifest, store)
    except Exception as exc:
        result = ManifestVerificationResult(
            valid=False,
            capture_id=capture.id,
            checked_artefacts=len(artifacts),
            signature_valid=False,
            reason=f"Manifest read/verification failed: {exc}",
        )

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="evidence:verify",
            object_ref=f"capture:{capture.id}",
            details={
                "valid": result.valid,
                "checked_artefacts": result.checked_artefacts,
                "broken_artefacts": list(result.broken_artefacts),
            },
        )
    return result


@router.get("/{capture_id}/artefacts/{sha256}")
async def read_capture_artefact(
    capture_id: UUID,
    sha256: str,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Response:
    """Read an immutable artefact and log chain-of-custody into audit_event (EVD-5)."""
    capture, scope = await _load_capture_scope(session, capture_id)
    if not await opa.check_allow(action="evidence:read", user=user, resource=scope):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    art = (
        await session.execute(
            select(Artifact).where(Artifact.capture_id == capture.id, Artifact.sha256 == sha256)
        )
    ).scalar_one_or_none()
    if art is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artefact not found")

    store = WORMStore()
    try:
        content = store.read_verified(art.storage_uri, art.sha256)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=f"Integrity failure: {exc}"
        ) from exc

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="evidence:read",
            object_ref=f"artifact:{art.id}",
            details={"capture_id": str(capture.id), "sha256": art.sha256},
        )
    media_type = (
        "image/png" if art.artifact_type.startswith("screenshot") else "application/octet-stream"
    )
    return Response(content=content, media_type=media_type)


@router.post("/{capture_id}/legal-hold")
async def set_capture_legal_hold(
    capture_id: UUID,
    payload: LegalHoldRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Configure retention and legal_hold flag on all capture artefacts (EVD-6)."""
    capture, scope = await _load_capture_scope(session, capture_id)
    if not await opa.check_allow(action="indicator:verify", user=user, resource=scope):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    artifacts = list(
        (await session.execute(select(Artifact).where(Artifact.capture_id == capture.id))).scalars()
    )
    store = WORMStore()
    for art in artifacts:
        store.set_legal_hold(
            art.storage_uri,
            legal_hold=payload.legal_hold,
            retention_days=payload.retention_days,
        )

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="evidence:legal_hold",
            object_ref=f"capture:{capture.id}",
            details={"legal_hold": payload.legal_hold, "retention_days": payload.retention_days},
        )
    return {
        "capture_id": str(capture.id),
        "legal_hold": payload.legal_hold,
        "retention_days": payload.retention_days,
        "updated_artefacts": len(artifacts),
    }
