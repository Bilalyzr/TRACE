"""Batch ingestion endpoints (POST /v1/ingest/batches, GET /v1/ingest/batches/{id})."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core import MAX_INGEST_BYTES, format_rejection_report_csv

from trace_api.auth import OPAClient, get_current_user, get_opa_client
from trace_api.db.models import IngestBatch
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.services import ingest_batch_file
from trace_domain import UserPrincipal

router = APIRouter(prefix="/v1/ingest", tags=["ingest"])


@router.post("/batches")
async def upload_ingest_batch(
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    file: Annotated[UploadFile, File(...)],
    confirm_schema: Annotated[bool, Form()] = False,
    profile_id: Annotated[str | None, Form()] = None,
    unit: Annotated[str | None, Form()] = None,
    district: Annotated[str | None, Form()] = None,
) -> dict[str, object]:
    target_unit = unit or user.unit
    target_district = district or user.district
    allowed = await opa.check_allow(
        action="ingest:write",
        user=user,
        resource={"unit": target_unit, "district": target_district},
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OPA policy denied batch ingestion",
        )

    raw_bytes = await file.read(MAX_INGEST_BYTES + 1)
    if len(raw_bytes) > MAX_INGEST_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Uploaded file exceeds 200 MB limit",
        )

    filename = file.filename or "upload.xlsx"
    try:
        async with get_audit_sessionmaker()() as audit_session:
            outcome = await ingest_batch_file(
                session,
                raw_bytes=raw_bytes,
                filename=filename,
                actor=user.user_id,
                unit=target_unit,
                district=target_district,
                forced_profile_id=profile_id,
                confirm_schema=confirm_schema,
                audit_session=audit_session,
            )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return {
        "batch_id": str(outcome.batch_id),
        "status": outcome.status,
        "file_sha256": outcome.file_sha256,
        "storage_uri": outcome.storage_uri,
        "mapping_profile": outcome.mapping_profile,
        "schema_fingerprint": outcome.schema_fingerprint,
        "schema_confidence": outcome.schema_confidence,
        "column_map": outcome.column_map,
        "requires_schema_confirmation": outcome.requires_schema_confirmation,
        "total_rows": outcome.total_rows,
        "accepted_count": outcome.accepted_count,
        "rejected_count": outcome.rejected_count,
        "duplicate_count": outcome.duplicate_count,
    }


@router.get("/batches/{batch_id}")
async def get_ingest_batch(
    batch_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    batch = (
        await session.execute(select(IngestBatch).where(IngestBatch.id == batch_id))
    ).scalar_one_or_none()
    if batch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found")

    allowed = await opa.check_allow(
        action="ingest:read",
        user=user,
        resource={"unit": batch.unit, "district": batch.district},
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    return {
        "operations": [
            dict(r)
            for r in (
                await session.execute(
                    text(
                        """SELECT id,indicator_id,state,error_code FROM workflow_operation
            WHERE batch_id=:bid ORDER BY created_at,id"""
                    ),
                    {"bid": batch.id},
                )
            ).mappings()
        ],
        "batch_id": str(batch.id),
        "source_name": batch.source_name,
        "unit": batch.unit,
        "district": batch.district,
        "file_sha256": batch.file_sha256,
        "storage_uri": batch.storage_uri,
        "mapping_profile": batch.mapping_profile,
        "schema_confirmed": batch.schema_confirmed,
        "status": batch.status,
        "record_count": batch.record_count,
        "accepted_count": batch.accepted_count,
        "rejected_count": batch.rejected_count,
        "duplicate_count": batch.duplicate_count,
        "rejection_report": batch.rejection_report,
        "created_by": batch.created_by,
        "created_at": batch.created_at.isoformat(),
    }


@router.get("/batches/{batch_id}/rejections")
async def download_batch_rejections(
    batch_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Response:
    batch = (
        await session.execute(select(IngestBatch).where(IngestBatch.id == batch_id))
    ).scalar_one_or_none()
    if batch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found")

    allowed = await opa.check_allow(
        action="ingest:read",
        user=user,
        resource={"unit": batch.unit, "district": batch.district},
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    csv_body = format_rejection_report_csv(batch.rejection_report)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="rejections-{batch_id}.csv"'},
    )
