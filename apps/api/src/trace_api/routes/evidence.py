"""Evidence verification, chain-of-custody read/export, and legal hold routes (EVD-1..EVD-6)."""

from __future__ import annotations

import asyncio
import os
from collections import Counter
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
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


def profile_for(kind: str) -> str | None:
    if kind.startswith("screenshot"):
        return "desktop" if "desktop" in kind else "mobile"
    return None


def media_for(kind: str) -> str:
    if kind.startswith("screenshot"):
        return "image/png"
    return {
        "dom_html": "text/html",
        "visible_text": "text/plain",
        "manifest": "application/json",
        "har": "application/json",
        "warc": "application/gzip",
    }.get(kind, "application/octet-stream")


class CaptureIntegrityError(ValueError):
    def __init__(self, result: ManifestVerificationResult) -> None:
        super().__init__("Capture integrity failure")
        self.result = result


async def capture_index(session: AsyncSession, capture: Capture) -> dict[str, Any]:
    """Validate trusted signed content and the exact persisted artifact index."""
    artifacts = list(
        await session.scalars(
            select(Artifact)
            .where(Artifact.capture_id == capture.id)
            .order_by(Artifact.artifact_type, Artifact.sha256, Artifact.id)
        )
    )
    manifests = [a for a in artifacts if a.artifact_type == "manifest"]
    if len(manifests) != 1 or manifests[0].quarantine_status != "clean":
        raise ValueError("Manifest unavailable")
    row = manifests[0]
    store = WORMStore()

    def reference(value: str) -> str:
        if store.remote:
            return value
        resolved = store._resolve_path(value).resolve()
        if not resolved.is_relative_to(store.root.resolve()):
            raise ValueError("Artifact outside evidence store")
        return str(resolved)

    reference(row.storage_uri)
    raw = await asyncio.to_thread(store.read_verified, row.storage_uri, row.sha256)
    manifest = CaptureManifest.model_validate_json(raw)
    trusted = {
        key.strip().lower()
        for key in os.environ.get("TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", "").split(",")
        if key.strip()
    }
    if (
        manifest.public_key_hex not in trusted
        or manifest.capture_id != capture.id
        or manifest.job_id != capture.job_id
        or manifest.target_url != capture.target_url
        or manifest.final_url != capture.final_url
        or len(raw) != row.size_bytes
        or (row.ed25519_sig_hex and row.ed25519_sig_hex != manifest.signature_hex)
    ):
        raise ValueError("Manifest identity or signer mismatch")

    # A durable bridge receipt anchors the exact manifest accepted for this capture.
    receipt = (
        (
            await session.execute(
                text("""SELECT j.signer,j.result FROM enclave_job j
        JOIN workflow_operation o ON o.id=j.operation_id
        WHERE j.job_id=:id AND o.indicator_id=:indicator"""),
                {"id": capture.job_id, "indicator": capture.indicator_id},
            )
        )
        .mappings()
        .first()
    )
    if receipt and (
        receipt["signer"] != manifest.public_key_hex
        or not receipt["result"]
        or receipt["result"].get("manifest_sha256") != row.sha256
        or reference(receipt["result"].get("manifest_uri") or "") != reference(row.storage_uri)
    ):
        raise ValueError("Manifest receipt mismatch")
    expected = Counter(
        (a.artifact_type, a.sha256, reference(a.storage_key), a.size_bytes)
        for a in manifest.artefacts
    )
    actual = Counter(
        (a.artifact_type, a.sha256, reference(a.storage_uri), a.size_bytes)
        for a in artifacts
        if a.id != row.id
    )
    if expected != actual or not manifest.artefacts:
        raise ValueError("Manifest index mismatch")
    result = await asyncio.to_thread(verify_manifest_and_artefacts, manifest, store)
    if not result.valid:
        raise CaptureIntegrityError(result)
    blocked_hashes = {
        a.sha256
        for a in artifacts
        if a.quarantine_status != "clean" or a.artifact_type == "manifest"
    }
    # For each artifact expose only safe metadata and opaque identifiers.
    return {
        "capture_id": str(capture.id),
        "manifest_sha256": row.sha256,
        "signed_manifest_sha256": manifest.manifest_sha256,
        "signer": manifest.public_key_hex,
        "captured_at": manifest.captured_at_utc,
        "profiles": sorted(
            {profile for a in artifacts if (profile := profile_for(a.artifact_type))}
        ),
        "artifacts": [
            {
                "id": str(a.id),
                "kind": a.artifact_type,
                "sha256": a.sha256,
                "media_type": media_for(a.artifact_type),
                "size_bytes": a.size_bytes,
                "profile": profile_for(a.artifact_type),
                "captured_at": manifest.captured_at_utc,
                "downloadable": a.sha256 not in blocked_hashes,
            }
            for a in artifacts
        ],
    }


async def _require_evidence(opa: OPAClient, user: UserPrincipal, scope: dict[str, str]) -> None:
    if (user.unit, user.district) not in {
        (scope["unit"], scope["district"]),
        ("hq", "statewide"),
    } or not await opa.check_allow(action="evidence:read", user=user, resource=scope):
        raise HTTPException(403, "Evidence access denied")


@router.get("/{capture_id}/manifest")
async def manifest_index(
    capture_id: UUID,
    response: Response,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, Any]:
    capture, scope = await _load_capture_scope(session, capture_id)
    await _require_evidence(opa, user, scope)
    response.headers["Cache-Control"] = "no-store"
    try:
        index = await capture_index(session, capture)
    except Exception as exc:
        raise HTTPException(409, "Capture integrity unavailable") from exc
    # Assessment flags reference a capture UUID (or an artifact digest/UUID).
    from trace_api.db.models import Assessment

    rows = await session.scalars(
        select(Assessment).where(
            Assessment.indicator_id == capture.indicator_id,
            Assessment.unit == scope["unit"],
            Assessment.district == scope["district"],
        )
    )
    refs = {
        str(capture.id),
        *(a["id"] for a in index["artifacts"]),
        *(a["sha256"] for a in index["artifacts"]),
    }
    flags = set()
    analysis = set()
    for assessment in rows:
        rationale = assessment.rationale or {}
        if rationale.get("capture_id") == str(capture.id):
            signals = rationale.get("evidence_analysis", {})
            if signals.get("qr_decoded"):
                analysis.add("qr")
            if signals.get("ocr_detected"):
                analysis.add("ocr")
        for group in ("payment", "overall"):
            for flag in (rationale.get(group) or {}).get("flags", []):
                ref = flag.get("evidence_id") or rationale.get("capture_id")
                if flag.get("triggered") and ref in refs and flag.get("id"):
                    flags.add(str(flag["id"]))
    index["flag_ids"] = sorted(flags)
    index["qr_ocr_references"] = [
        {"id": a["id"], "kind": a["kind"], "sha256": a["sha256"]}
        for a in index["artifacts"]
        if a["kind"].startswith(("qr", "ocr"))
    ]
    for kind in sorted(analysis):
        index["qr_ocr_references"].append(
            {"kind": kind, "id": str(capture.id), "sha256": index["manifest_sha256"]}
        )
    return index


@router.get("/{capture_id}/verify", response_model=ManifestVerificationResult)
async def verify_capture_evidence(
    capture_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> ManifestVerificationResult:
    """Recompute SHA-256 of every stored artefact and verify manifest Ed25519 signature (EVD-3)."""
    capture, scope = await _load_capture_scope(session, capture_id)
    await _require_evidence(opa, user, scope)
    try:
        index = await capture_index(session, capture)
        result = ManifestVerificationResult(
            valid=True,
            capture_id=capture.id,
            checked_artefacts=len(index["artifacts"]) - 1,
            signature_valid=True,
        )
    except CaptureIntegrityError as exc:
        result = exc.result.model_copy(
            update={
                "broken_artefacts": tuple(k.split(":", 1)[0] for k in exc.result.broken_artefacts),
                "reason": "Capture integrity failure",
            }
        )
    except Exception:
        result = ManifestVerificationResult(
            valid=False,
            capture_id=capture.id,
            checked_artefacts=0,
            signature_valid=False,
            reason="Capture integrity or signer verification failed",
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
    await _require_evidence(opa, user, scope)
    rows = list(
        await session.scalars(
            select(Artifact)
            .where(Artifact.capture_id == capture.id, Artifact.sha256 == sha256)
            .order_by(Artifact.id)
        )
    )
    if not rows or any(
        a.quarantine_status != "clean" or a.artifact_type == "manifest" for a in rows
    ):
        raise HTTPException(404, "Artefact unavailable")
    art = rows[0]
    try:
        await capture_index(session, capture)
        content = await asyncio.to_thread(WORMStore().read_verified, art.storage_uri, art.sha256)
    except Exception as exc:
        raise HTTPException(409, "Integrity failure") from exc

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="evidence:read",
            object_ref=f"artifact:{art.id}",
            details={"capture_id": str(capture.id), "sha256": art.sha256},
        )
    media_type = media_for(art.artifact_type)
    if media_type == "image/png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        raise HTTPException(409, "Invalid image format")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{art.sha256}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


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
    if (user.unit, user.district) not in {
        (scope["unit"], scope["district"]),
        ("hq", "statewide"),
    } or not await opa.check_allow(action="indicator:verify", user=user, resource=scope):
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
