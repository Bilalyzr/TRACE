"""Model & Prompt Registry, agent kill-switch, and evaluation export routes (MDL-1..MDL-4)."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_agents import PromptRegistry, ValkeyKillSwitch, load_model_manifest
from trace_api.audit import AuditService
from trace_api.auth import require_policy
from trace_api.config import get_settings
from trace_api.db.models import ConfigVersion
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_domain import UserPrincipal

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1", tags=["models-prompts"])


class PromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_type: str = Field(pattern="^(model|prompt)$")
    artifact_id: str = Field(min_length=1, max_length=128)
    version_tag: str = Field(min_length=1, max_length=64)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    eval_passed: bool = False
    eval_metrics: dict[str, float] = Field(default_factory=dict)


class KillSwitchUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    reason: str = Field(default="", max_length=256)


@router.get("/models")
async def list_models(
    _user: Annotated[UserPrincipal, Depends(require_policy("model:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    entries = load_model_manifest()
    promoted = (
        (
            await session.execute(
                select(ConfigVersion)
                .where(ConfigVersion.config_type == "model_promotion")
                .order_by(ConfigVersion.published_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return {
        "manifest": [
            {
                "id": m.id,
                "name": m.name,
                "version": m.version,
                "quantization": m.quantization,
                "runtime": m.runtime,
                "license": m.license,
                "weights_sha256": m.weights_sha256,
                "task_assignment": list(m.task_assignment),
                "purpose": m.purpose,
            }
            for m in entries
        ],
        "promotions": [
            {
                "version_tag": p.version_tag,
                "sha256": p.sha256,
                "payload": p.payload,
                "published_by": p.published_by,
                "published_at": p.published_at.isoformat(),
            }
            for p in promoted
        ],
    }


@router.get("/prompts")
async def list_prompts(
    _user: Annotated[UserPrincipal, Depends(require_policy("prompt:read"))],
) -> list[dict[str, object]]:
    reg = PromptRegistry()
    return [
        {
            "name": p.name,
            "version": p.version,
            "prompt_hash": p.prompt_hash,
            "schema_title": p.schema.get("title", ""),
        }
        for p in reg.list_versions()
    ]


@router.post("/models/promote")
async def promote_model_or_prompt(
    payload: PromoteRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("config:write"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    if not payload.eval_passed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Promotion blocked: offline evaluation gate must pass (eval_passed=true)",
        )
    # Enforce server-side evaluation metric thresholds when provided.
    metrics = payload.eval_metrics
    macro_f1 = metrics.get("classification_macro_f1", metrics.get("macro_f1"))
    if macro_f1 is not None and macro_f1 < 0.75:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Promotion blocked: classification macro-F1 {macro_f1} < 0.75",
        )
    hall_rej = metrics.get("hallucination_rejection_rate")
    if hall_rej is not None and hall_rej < 1.0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Promotion blocked: hallucination_rejection_rate must equal 1.0",
        )
    vic_leaks = metrics.get("victim_to_indicator_leaks")
    if vic_leaks is not None and vic_leaks > 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Promotion blocked: victim_to_indicator_leaks must be 0",
        )
    vic_err = metrics.get("victim_to_suspect_error_rate")
    if vic_err is not None and vic_err > 0.01:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Promotion blocked: victim_to_suspect_error_rate must be <= 0.01",
        )
    role_acc = metrics.get("role_attribution_accuracy")
    if role_acc is not None and role_acc < 0.90:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Promotion blocked: role_attribution_accuracy must be >= 0.90",
        )

    manifest_verified = False
    if payload.artifact_type == "model":
        entries = load_model_manifest()
        match = next(
            (m for m in entries if payload.artifact_id in (m.id, m.name)),
            None,
        )
        if match is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Promotion blocked: model {payload.artifact_id} not found in manifest",
            )
        if not match.weights_sha256 or len(match.weights_sha256) != 64:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Promotion blocked: model {payload.artifact_id} lacks a pinned "
                    "weights_sha256 in models/manifest.yaml"
                ),
            )
        if match.weights_sha256.lower() != payload.sha256.lower():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Promotion blocked: sha256 does not match models/manifest.yaml pin",
            )
        manifest_verified = True

    cfg_type = f"{payload.artifact_type}_promotion"
    rec = ConfigVersion(
        id=uuid4(),
        config_type=cfg_type,
        version_tag=f"{payload.artifact_id}:{payload.version_tag}",
        sha256=payload.sha256,
        payload={
            "artifact_id": payload.artifact_id,
            "version": payload.version_tag,
            "eval_metrics": payload.eval_metrics,
            "model_manifest_verified": manifest_verified,
        },
        published_by=user.user_id,
    )
    session.add(rec)
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="registry:promote",
            object_ref=f"{payload.artifact_type}:{payload.artifact_id}",
            details={
                "version_tag": payload.version_tag,
                "sha256": payload.sha256,
                "eval_metrics": payload.eval_metrics,
            },
        )
    return {"status": "promoted", "id": str(rec.id), "version_tag": rec.version_tag}


@router.post("/agents/{agent_name}/kill-switch")
async def set_agent_kill_switch(
    agent_name: str,
    payload: KillSwitchUpdateRequest,
    user: Annotated[UserPrincipal, Depends(require_policy("agent:kill_switch"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    settings = get_settings()
    ks = ValkeyKillSwitch(settings.valkey_url)
    try:
        await ks.set_enabled(agent_name, payload.enabled)
    except Exception as exc:
        logger.warning("Valkey kill-switch update skipped for %s: %s", agent_name, exc)

    raw = json.dumps({"agent_name": agent_name, "enabled": payload.enabled}, sort_keys=True)
    session.add(
        ConfigVersion(
            id=uuid4(),
            config_type="agent_kill_switch",
            version_tag=agent_name,
            sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            payload={"enabled": payload.enabled, "reason": payload.reason},
            published_by=user.user_id,
        )
    )
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="agent:kill_switch",
            object_ref=f"agent:{agent_name}",
            details={"enabled": payload.enabled, "reason": payload.reason},
        )
    return {"agent_name": agent_name, "enabled": payload.enabled}


@router.get("/eval/export-corrections")
async def export_corrections_jsonl(
    user: Annotated[UserPrincipal, Depends(require_policy("eval:export"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Response:
    rows = (
        (
            await session.execute(
                select(ConfigVersion)
                .where(ConfigVersion.config_type == "mention_correction")
                .order_by(ConfigVersion.published_at.asc())
            )
        )
        .scalars()
        .all()
    )

    lines = [
        json.dumps(
            {
                "correction_id": str(r.id),
                "complaint_id": r.version_tag,
                "sha256": r.sha256,
                **r.payload,
                "corrected_by": r.published_by,
                "corrected_at": r.published_at.isoformat(),
            },
            sort_keys=True,
        )
        for r in rows
    ]
    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="eval:export",
            object_ref="dataset:corrections",
            details={"count": len(lines)},
        )
    body = ("\n".join(lines) + "\n") if lines else ""
    return Response(
        content=body,
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="analyst_corrections.jsonl"'},
    )
