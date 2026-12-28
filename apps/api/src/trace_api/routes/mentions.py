"""Complaint attribution agent runner and analyst mention correction API (EXT-4..EXT-9)."""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from trace_agents import (
    AgentRuntime,
    AgentTraceEvent,
    ConstrainedLLMClient,
    ExtractionAttributionAgent,
    LangfuseClient,
    OPAToolGuard,
    TraceLogger,
    ValkeyKillSwitch,
)
from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client
from trace_api.config import get_settings
from trace_api.db.crypto import decrypt_pii, encrypt_pii
from trace_api.db.models import Complaint, ConfigVersion, Indicator, Mention
from trace_api.db.session import get_app_sessionmaker, get_audit_sessionmaker, get_db_session
from trace_api.services.registry_service import reconcile_indicator_complaint_counts
from trace_domain import IndicatorType, MentionRole, RegistryStatus, UserPrincipal
from trace_extract import canonicalize_indicator

router = APIRouter(prefix="/v1/complaints", tags=["attribution"])


class ComplaintSearch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reference: str = Field(min_length=1, max_length=128)


@router.post("/search")
async def search_complaints(
    payload: ComplaintSearch,
    response: Response,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    response.headers["Cache-Control"] = "no-store"
    scope = {"unit": user.unit, "district": user.district}
    if not await opa.check_allow(action="case:read", user=user, resource=scope):
        raise HTTPException(403, "Case search denied")
    match = (Complaint.ncrp_id == payload.reference) | (Complaint.external_ref == payload.reference)
    try:
        opaque_id = UUID(payload.reference)
    except ValueError:
        pass
    else:
        match = match | (Complaint.id == opaque_id)
    query = select(
        Complaint.id,
        Complaint.unit,
        Complaint.district,
        Complaint.fraud_category,
        Complaint.reported_at,
    ).where(match)
    if (user.unit, user.district) != ("hq", "statewide"):
        query = query.where(Complaint.unit == user.unit, Complaint.district == user.district)
    rows = (
        await session.execute(query.order_by(Complaint.reported_at.desc(), Complaint.id).limit(51))
    ).all()
    items = []
    for row in rows[:50]:
        ids = await session.scalars(
            select(Indicator.id)
            .join(Mention, Mention.indicator_id == Indicator.id)
            .where(
                Mention.complaint_id == row.id,
                Mention.is_victim_pii.is_(False),
                Mention.mention_role != "victim",
            )
            .distinct()
            .order_by(Indicator.id)
            .limit(100)
        )
        items.append(
            {
                "id": row.id,
                "category": row.fraud_category,
                "reported_at": row.reported_at,
                "indicator_ids": list(ids),
            }
        )
    return {"items": items, "truncated": len(rows) > 50}


class MentionCorrectionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mention_id: UUID
    corrected_role: MentionRole
    corrected_type: IndicatorType | None = None
    notes: str = Field(default="", max_length=512)


class MentionCorrectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    corrections: list[MentionCorrectionItem] = Field(min_length=1, max_length=100)


def _build_default_runtime() -> AgentRuntime:
    settings = get_settings()
    backend: Literal["llamacpp", "vllm"] = "vllm" if settings.llm_backend == "vllm" else "llamacpp"
    llm = ConstrainedLLMClient(base_url=settings.llm_base_url, backend=backend)
    opa_guard = OPAToolGuard(opa_url=settings.opa_agent_tools_url)

    async def _audit_sink(event: AgentTraceEvent) -> None:
        async with get_audit_sessionmaker()() as audit_sess:
            await AuditService.append_event(
                audit_sess,
                actor=event.agent_name,
                action="agent:run",
                object_ref=f"trace:{event.trace_id}",
                details={
                    "tokens_in": event.tokens_in,
                    "tokens_out": event.tokens_out,
                    "latency_ms": event.latency_ms,
                    "repair_attempted": event.repair_attempted,
                    "routed_to_human": event.routed_to_human,
                    "status": event.status,
                },
                model_version=event.model_version,
                prompt_template_hash=event.prompt_hash,
            )

    langfuse = LangfuseClient(
        base_url=settings.langfuse_url,
        public_key=settings.langfuse_public_key,
        secret_key=settings.langfuse_secret_key,
    )

    async def _db_kill_switch(agent_name: str) -> bool:
        async with get_app_sessionmaker()() as sess:
            rec = (
                await sess.execute(
                    select(ConfigVersion)
                    .where(
                        ConfigVersion.config_type == "agent_kill_switch",
                        ConfigVersion.version_tag == agent_name,
                    )
                    .order_by(ConfigVersion.published_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if rec is None:
                return True
            return bool((rec.payload or {}).get("enabled", True))

    return AgentRuntime(
        llm_client=llm,
        opa_guard=opa_guard,
        kill_switch=ValkeyKillSwitch(settings.valkey_url, db_fallback=_db_kill_switch),
        trace_logger=TraceLogger(audit_callback=_audit_sink, langfuse=langfuse),
    )


def get_attribution_agent() -> ExtractionAttributionAgent:
    return ExtractionAttributionAgent(runtime=_build_default_runtime())


@router.post("/{complaint_id}/attribute")
async def run_complaint_attribution(
    complaint_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    agent: Annotated[ExtractionAttributionAgent, Depends(get_attribution_agent)],
) -> dict[str, object]:
    complaint = (
        await session.execute(select(Complaint).where(Complaint.id == complaint_id))
    ).scalar_one_or_none()
    if complaint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found")

    allowed = await opa.check_allow(
        action="agent:attribute",
        user=user,
        resource={"unit": complaint.unit, "district": complaint.district},
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    res = await agent.run(
        narrative=complaint.narrative_redacted,
        suspect_details=complaint.suspect_details or "",
    )

    from trace_api.services.ingest_service import (
        _load_effective_whitelist,
        is_domain_whitelisted,
    )

    suffixes, wl_domains = await _load_effective_whitelist(session)

    persisted_mentions: list[dict[str, object]] = []
    touched_indicator_ids: set[UUID] = set()
    for m in res.merged_mentions:
        indicator_id: UUID | None = None
        encrypted_val: bytes | None = None
        is_victim = bool(m.is_victim_pii or m.role == MentionRole.VICTIM)

        if is_victim:
            # EXT-7: Strictly segregate victim PII; NEVER promote to indicator table
            encrypted_val = await encrypt_pii(session, m.value)
        elif m.promote_to_indicator:
            is_wl = (
                is_domain_whitelisted(m.canonical_value, suffixes=suffixes, domains=wl_domains)
                if m.indicator_type.value in ("url", "domain")
                else False
            )
            ins = pg_insert(Indicator).values(
                id=uuid4(),
                indicator_type=m.indicator_type.value,
                canonical_value=m.canonical_value,
                registry_status=(
                    RegistryStatus.WHITELISTED_BENIGN.value if is_wl else RegistryStatus.NEW.value
                ),
                is_whitelisted=is_wl,
                unit=complaint.unit,
                district=complaint.district,
                complaint_count=1,
            )
            upsert = ins.on_conflict_do_update(
                index_elements=["indicator_type", "canonical_value"],
                set_={"last_seen_at": func.now()},
            ).returning(Indicator.id)
            indicator_id = (await session.execute(upsert)).scalar_one()
            touched_indicator_ids.add(indicator_id)

        existing_mention = None
        if indicator_id is not None:
            existing_mention = (
                await session.execute(
                    select(Mention).where(
                        Mention.complaint_id == complaint.id,
                        Mention.indicator_id == indicator_id,
                        Mention.mention_role == m.role.value,
                    )
                )
            ).scalar_one_or_none()
        if existing_mention is not None:
            mention_row = existing_mention
        else:
            mention_row = Mention(
                id=uuid4(),
                complaint_id=complaint.id,
                indicator_id=indicator_id,
                mention_role=m.role.value,
                is_victim_pii=is_victim,
                encrypted_value=encrypted_val,
                context_snippet=(
                    "[VICTIM_PII_ENCRYPTED]"
                    if is_victim
                    else f"{m.source}:{m.confidence_tier}:{m.value}"[:200]
                ),
            )
            session.add(mention_row)
        persisted_mentions.append(
            {
                "mention_id": str(mention_row.id),
                "value": "[VICTIM_PII_ENCRYPTED]" if is_victim else m.canonical_value,
                "type": m.indicator_type.value,
                "role": m.role.value,
                "confidence_tier": m.confidence_tier,
                "needs_review": m.needs_review,
                "promoted": indicator_id is not None,
            }
        )

    await session.flush()
    if touched_indicator_ids:
        await reconcile_indicator_complaint_counts(session, list(touched_indicator_ids))
    await session.commit()
    return {
        "complaint_id": str(complaint.id),
        "language": res.language,
        "agent_status": res.agent_result.status,
        "routed_to_human": res.agent_result.routed_to_human,
        "rejected_hallucinations": len(res.rejected_hallucinations),
        "mentions": persisted_mentions,
    }


def _parse_snippet_indicator(snippet: str) -> tuple[IndicatorType, str] | None:
    """Extract (IndicatorType, canonical_value) from an unattributed/platform_reference snippet."""
    if not snippet or snippet == "[VICTIM_PII_ENCRYPTED]":
        return None
    for prefix in ("unattributed:", "platform_reference:", "deterministic_only:"):
        if snippet.startswith(prefix):
            rest = snippet[len(prefix) :]
            if ":" not in rest:
                return None
            raw_type, raw_val_and_span = rest.split(":", 1)
            raw_val = raw_val_and_span.rsplit("@", 1)[0]
            try:
                itype = IndicatorType(raw_type.strip().lower())
            except ValueError:
                return None
            canon = canonicalize_indicator(itype, raw_val)
            return (itype, canon) if canon is not None else None
    return None


@router.get("/{complaint_id}/mentions")
async def list_complaint_mentions(
    complaint_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """List all persisted mentions for a complaint with victim PII masked."""
    complaint = (
        await session.execute(select(Complaint).where(Complaint.id == complaint_id))
    ).scalar_one_or_none()
    if complaint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found")
    if not await opa.check_allow(
        action="case:read",
        user=user,
        resource={"unit": complaint.unit, "district": complaint.district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")
    rows = (
        (
            await session.execute(
                select(Mention)
                .where(Mention.complaint_id == complaint.id)
                .order_by(Mention.created_at.asc(), Mention.id.asc())
            )
        )
        .scalars()
        .all()
    )
    return {
        "complaint_id": str(complaint.id),
        "mentions": [
            {
                "id": str(m.id),
                "indicator_id": str(m.indicator_id) if m.indicator_id else None,
                "mention_role": m.mention_role,
                "is_victim_pii": m.is_victim_pii,
                "context_snippet": (
                    "[VICTIM_PII_ENCRYPTED]" if m.is_victim_pii else m.context_snippet
                ),
                "needs_review": m.mention_role == MentionRole.UNKNOWN.value,
            }
            for m in rows
        ],
    }


@router.patch("/{complaint_id}/mentions")
async def correct_complaint_mentions(
    complaint_id: UUID,
    payload: MentionCorrectionRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Analyst correction endpoint logging human fixes for JSONL evaluation export (EXT-9)."""
    complaint = (
        await session.execute(select(Complaint).where(Complaint.id == complaint_id))
    ).scalar_one_or_none()
    if complaint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Complaint not found")

    allowed = await opa.check_allow(
        action="complaint:correct_mentions",
        user=user,
        resource={"unit": complaint.unit, "district": complaint.district},
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    from trace_api.services.ingest_service import (
        _load_effective_whitelist,
        is_domain_whitelisted,
    )

    suffixes, wl_domains = await _load_effective_whitelist(session)
    affected_indicator_ids: set[UUID] = set()
    updated_count = 0
    for item in payload.corrections:
        mention = (
            await session.execute(
                select(Mention).where(
                    Mention.id == item.mention_id,
                    Mention.complaint_id == complaint.id,
                )
            )
        ).scalar_one_or_none()
        if mention is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Mention {item.mention_id} not found on complaint {complaint_id}",
            )

        prev_role = mention.mention_role
        prev_indicator_id = mention.indicator_id
        mention.mention_role = item.corrected_role.value
        if item.corrected_role == MentionRole.VICTIM:
            # EXT-7: Sever any indicator link and encrypt snippet if reclassified to victim
            if prev_indicator_id is not None:
                affected_indicator_ids.add(prev_indicator_id)
            mention.is_victim_pii = True
            mention.indicator_id = None
            if mention.encrypted_value is None and mention.context_snippet:
                mention.encrypted_value = await encrypt_pii(session, mention.context_snippet)
                mention.context_snippet = "[VICTIM_PII_ENCRYPTED]"
        elif item.corrected_role in (MentionRole.PLATFORM_REFERENCE, MentionRole.UNKNOWN):
            mention.is_victim_pii = False
            if prev_indicator_id is not None:
                affected_indicator_ids.add(prev_indicator_id)
                mention.indicator_id = None
        else:
            mention.is_victim_pii = False
            if (
                item.corrected_role == MentionRole.SUSPECT
                and mention.indicator_id is None
                and prev_role != MentionRole.VICTIM.value
            ):
                parsed = _parse_snippet_indicator(mention.context_snippet)
                if parsed is not None:
                    p_type, p_val = parsed
                    eff_type = item.corrected_type or p_type
                    eff_canon = canonicalize_indicator(eff_type, p_val)
                    if eff_canon is not None:
                        is_wl = (
                            is_domain_whitelisted(
                                eff_canon, suffixes=suffixes, domains=wl_domains
                            )
                            if eff_type.value in ("url", "domain")
                            else False
                        )
                        ins = pg_insert(Indicator).values(
                            id=uuid4(),
                            indicator_type=eff_type.value,
                            canonical_value=eff_canon,
                            registry_status=(
                                RegistryStatus.WHITELISTED_BENIGN.value
                                if is_wl
                                else RegistryStatus.NEW.value
                            ),
                            is_whitelisted=is_wl,
                            unit=complaint.unit,
                            district=complaint.district,
                            complaint_count=1,
                        )
                        upsert = ins.on_conflict_do_update(
                            index_elements=["indicator_type", "canonical_value"],
                            set_={"last_seen_at": func.now()},
                        ).returning(Indicator.id)
                        linked_id = (await session.execute(upsert)).scalar_one()
                        mention.indicator_id = linked_id
                        affected_indicator_ids.add(linked_id)

        corr_payload = {
            "mention_id": str(mention.id),
            "previous_role": prev_role,
            "corrected_role": item.corrected_role.value,
            "corrected_type": item.corrected_type.value if item.corrected_type else None,
            "indicator_id": str(mention.indicator_id) if mention.indicator_id else None,
            "notes": item.notes,
        }
        raw_corr = json.dumps(corr_payload, sort_keys=True)
        session.add(
            ConfigVersion(
                id=uuid4(),
                config_type="mention_correction",
                version_tag=str(complaint.id),
                sha256=hashlib.sha256(raw_corr.encode("utf-8")).hexdigest(),
                payload=corr_payload,
                published_by=user.user_id,
            )
        )
        updated_count += 1

    await session.flush()
    if affected_indicator_ids:
        await reconcile_indicator_complaint_counts(session, list(affected_indicator_ids))
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="complaint:correct_mentions",
            object_ref=f"complaint:{complaint.id}",
            details={"updated_count": updated_count},
        )
    return {"complaint_id": str(complaint.id), "updated_count": updated_count}


@router.get("/{complaint_id}/victim-pii")
async def read_victim_pii(
    response: Response,
    complaint_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, str | None]:
    complaint = await session.get(Complaint, complaint_id)
    if complaint is None or not await opa.check_allow(
        action="complaint:decrypt",
        user=user,
        resource={"unit": complaint.unit, "district": complaint.district},
    ):
        raise HTTPException(status_code=403, detail="Access denied")
    response.headers["Cache-Control"] = "no-store"
    data = complaint.victim_pii_enc
    value = await decrypt_pii(session, data) if data else None
    async with get_audit_sessionmaker()() as audit:
        await AuditService.append_event(
            audit,
            actor=user.user_id,
            action="complaint:decrypt",
            object_ref=f"complaint:{complaint.id}",
            details={"available": bool(data)},
        )
    return {"victim_pii": value}
