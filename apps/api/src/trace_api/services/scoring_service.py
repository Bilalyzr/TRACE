"""Core Zone services for Payment Indicator Promotion (PAY-9) and Assessment Persistence (SCR-5)."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core.payment import PaymentAnalysisResult

from trace_api.db.models import Assessment, Edge, Indicator, Mention
from trace_domain import MentionRole, RegistryStatus, VerificationStatus
from trace_scoring import AssessmentScoreResult


async def promote_payment_indicators(
    session: AsyncSession,
    *,
    site_indicator_id: UUID,
    payment_result: PaymentAnalysisResult,
    unit: str = "hq",
    district: str = "statewide",
    complaint_ids: list[UUID] | None = None,
) -> list[UUID]:
    """Promote discovered payment identifiers into `indicator`, `edge`, and `mention` (PAY-9)."""
    promoted_ids: list[UUID] = []
    for item in payment_result.promotions:
        ins = pg_insert(Indicator).values(
            id=uuid4(),
            indicator_type=item.indicator_type.value,
            canonical_value=item.canonical_value,
            registry_status=RegistryStatus.NEW.value,
            unit=unit,
            district=district,
            complaint_count=len(complaint_ids) if complaint_ids else 1,
        )
        stmt = ins.on_conflict_do_update(
            index_elements=["indicator_type", "canonical_value"],
            set_={"last_seen_at": func.now()},
        ).returning(Indicator.id)
        ind_id = (await session.execute(stmt)).scalar_one()
        promoted_ids.append(ind_id)

        if ind_id != site_indicator_id:
            existing_edge = (
                await session.execute(
                    select(Edge.id).where(
                        Edge.src_indicator_id == site_indicator_id,
                        Edge.dst_indicator_id == ind_id,
                        Edge.edge_type == item.source_signal,
                    )
                )
            ).scalar_one_or_none()
            if existing_edge is None:
                session.add(
                    Edge(
                        id=uuid4(),
                        src_indicator_id=site_indicator_id,
                        dst_indicator_id=ind_id,
                        edge_type=item.source_signal,
                        strength="exact",
                        weight=1.0,
                        evidence_ref={"source": item.source_signal, "value": item.canonical_value},
                    )
                )

        for cid in complaint_ids or []:
            mention_stmt = (
                pg_insert(Mention)
                .values(
                    id=uuid4(),
                    complaint_id=cid,
                    indicator_id=ind_id,
                    role=MentionRole.SUSPECT.value,
                    extraction_method="payment_intel",
                    confidence=0.95,
                    span_start=0,
                    span_end=0,
                )
                .on_conflict_do_nothing(index_elements=["complaint_id", "indicator_id", "role"])
            )
            await session.execute(mention_stmt)

    await session.commit()
    return promoted_ids


async def persist_scored_assessment(
    session: AsyncSession,
    *,
    indicator_id: UUID,
    score_result: AssessmentScoreResult,
    fraud_category: str,
    classification_payload: dict[str, Any] | None = None,
    unit: str = "hq",
    district: str = "statewide",
    model_version: str | None = None,
    prompt_template_hash: str | None = None,
) -> Assessment:
    """Persist an Assessment row with ruleset_version and input_snapshot (SCR-5)."""
    rationale = {
        "status": score_result.status,
        "final_level": score_result.final_level.value,
        "recommended_action": score_result.recommended_action.value,
        "notice_blocked": score_result.notice_blocked,
        "overrides_applied": score_result.overrides_applied,
        "payment": score_result.payment.model_dump(mode="json"),
        "overall": score_result.overall.model_dump(mode="json"),
        "classification": classification_payload or {},
        "input_snapshot": score_result.input_snapshot,
        "snapshot_sha256": score_result.snapshot_sha256,
    }
    row = Assessment(
        id=uuid4(),
        indicator_id=indicator_id,
        fraud_category=fraud_category,
        risk_score=score_result.overall.percentage,
        verification_status=VerificationStatus.PENDING.value,
        whitelisted_conflict=score_result.notice_blocked,
        unit=unit,
        district=district,
        model_version=model_version,
        prompt_template_hash=prompt_template_hash,
        ruleset_version=score_result.ruleset_version,
        rationale=rationale,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row
