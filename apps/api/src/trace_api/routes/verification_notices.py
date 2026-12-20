"""Human Verification Workbench (HV-1..6), FRD-C Record, and Notice Generation (NTC-1..8)."""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core.workflows import HumanVerificationSignal, IndicatorWorkflow

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_current_user, get_opa_client, require_recent_auth
from trace_api.db.models import (
    Action,
    Alert,
    Artifact,
    Assessment,
    Capture,
    Complaint,
    Document,
    Edge,
    Indicator,
    Mention,
    Observation,
    Verification,
    WhitelistEntry,
)
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.documents import (
    NoticeValidationError,
    convert_docx_to_pdf,
    ensure_default_templates,
    render_bsa_certificate_docx,
    render_docx_from_template,
    resolve_addressee,
)
from trace_domain import UserPrincipal, VerificationStatus
from trace_evidence import WORMStore
from trace_scoring import RiskScoringEngine

router = APIRouter(prefix="/v1", tags=["verification-notices"])
_LOGGER = logging.getLogger(__name__)


class VerificationSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: UUID
    decision: VerificationStatus
    final_category: str | None = Field(default=None, max_length=64)
    confirmed_flags: list[str] | None = None
    rejected_flags: list[str] | None = None
    remarks: str = Field(default="", max_length=2000)
    supporting_evidence_ids: list[str] = Field(default_factory=list)


class BulkBenignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_ids: list[UUID] = Field(min_length=1, max_length=200)
    remarks: str = Field(default="Bulk benign clearance for low-risk items", max_length=500)


class NoticeDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    language: str = Field(default="en", pattern="^(en|ta|both)$")
    addressee_kind: str = Field(default="registrar", pattern="^(registrar|hosting|intermediary)$")
    justification_facts: str = Field(default="", max_length=4000)
    include_bsa_certificate: bool = False
    whitelist_override_approved: bool = False
    compliance_hours: int = Field(default=24, ge=1, le=720)


class NoticeApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    whitelist_override_approved: bool = False
    final_remarks: str = Field(default="", max_length=1000)


async def _load_indicator_or_404(session: AsyncSession, indicator_id: UUID) -> Indicator:
    ind = (
        await session.execute(select(Indicator).where(Indicator.id == indicator_id))
    ).scalar_one_or_none()
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found")
    return ind


@router.get("/indicators/{indicator_id}")
async def get_consolidated_indicator_record(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Return exact FRD-C Consolidated Output Record (PRD Sec 6.4, RPT-1)."""
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="indicator:read",
        user=user,
        resource={"unit": ind.unit, "district": ind.district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    complaints = (
        (
            await session.execute(
                select(Complaint.external_ref)
                .join(Mention, Mention.complaint_id == Complaint.id)
                .where(Mention.indicator_id == ind.id)
            )
        )
        .scalars()
        .all()
    )
    latest_cap = (
        (
            await session.execute(
                select(Capture)
                .where(Capture.indicator_id == ind.id)
                .order_by(Capture.captured_at.desc())
            )
        )
        .scalars()
        .first()
    )
    latest_ass = (
        (
            await session.execute(
                select(Assessment)
                .where(Assessment.indicator_id == ind.id)
                .order_by(Assessment.created_at.desc())
            )
        )
        .scalars()
        .first()
    )
    observations = (
        (
            await session.execute(
                select(Observation)
                .where(Observation.indicator_id == ind.id)
                .order_by(Observation.observed_at.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    artefact_count = 0
    if latest_cap is not None:
        artefact_count = len(
            (await session.execute(select(Artifact.id).where(Artifact.capture_id == latest_cap.id)))
            .scalars()
            .all()
        )
    latest_ver: Verification | None = None
    if latest_ass is not None:
        latest_ver = (
            (
                await session.execute(
                    select(Verification)
                    .where(Verification.assessment_id == latest_ass.id)
                    .order_by(Verification.verified_at.desc())
                )
            )
            .scalars()
            .first()
        )

    rat = dict(latest_ass.rationale or {}) if latest_ass else {}
    snap = dict(rat.get("input_snapshot") or {})
    pay_snap = dict(snap.get("payment") or {})
    dom_snap = dict(snap.get("domain") or {})
    cls_payload = dict(rat.get("classification") or {})
    pay_bd = dict(rat.get("payment") or {})
    overall_bd = dict(rat.get("overall") or {})

    review_suggested = any(
        bool((o.payload or {}).get("review_suggested"))
        for o in observations
        if o.observation_type == "review_suggested"
    )

    domain_val = urlsplit(ind.canonical_value).hostname or ind.canonical_value
    all_flags = list(overall_bd.get("flags") or [])
    payment_red_flags = [
        f["id"] for f in all_flags if f.get("group") == "payment" and f.get("triggered")
    ]
    website_red_flags = [
        f["id"] for f in all_flags if f.get("group") != "payment" and f.get("triggered")
    ]

    return {
        "indicator_id": str(ind.id),
        "complaint_ids": list(dict.fromkeys(complaints)),
        "url": ind.canonical_value,
        "final_url": latest_cap.final_url if latest_cap else ind.canonical_value,
        "domain": domain_val,
        "website_type_ai": cls_payload.get("primary_category"),
        "website_type_verified": (
            latest_ass.fraud_category
            if latest_ass and latest_ass.verification_status == "confirmed"
            else None
        ),
        "blacklist_status": ind.blacklist_status,
        "blacklist_source": "internal_ccw" if ind.blacklist_status != "unknown" else None,
        "domain_created_at": dom_snap.get("created_at"),
        "hosting_ips": dom_snap.get("ips", []),
        "payment_modes": pay_snap.get("modes", []),
        "payment_gateway": pay_snap.get("gateways", []),
        "anonymous_transfer": bool(pay_snap.get("anonymous_transfer", False)),
        "suspicious_payment_indicators": (
            list(pay_snap.get("vpas", [])) + list(pay_snap.get("crypto_addresses", []))
        ),
        "payment_red_flags": payment_red_flags,
        "website_red_flags": website_red_flags,
        "payment_risk_percentage": float(pay_bd.get("percentage", 0.0) or 0.0),
        "red_flag_percentage": float(latest_ass.risk_score) if latest_ass else 0.0,
        "risk_level": rat.get("final_level", "low"),
        "ai_confidence": float(cls_payload.get("confidence", 0.0) or 0.0),
        "evidence_available": artefact_count > 0,
        "evidence_artefact_count": artefact_count,
        "human_verification_status": latest_ass.verification_status if latest_ass else "pending",
        "reviewer_remarks": latest_ver.notes if latest_ver else "",
        "action_recommended": rat.get("recommended_action", "monitor"),
        "captured_at": latest_cap.captured_at.isoformat() if latest_cap else None,
        "cluster_id": str(ind.cluster_id) if ind.cluster_id else None,
        "is_whitelisted": ind.is_whitelisted,
        "review_suggested": review_suggested,
        "assessment_id": str(latest_ass.id) if latest_ass else None,
    }


@router.get("/indicators/{indicator_id}/timeline")
async def get_indicator_timeline(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="indicator:read", user=user, resource={"unit": ind.unit, "district": ind.district}
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    obs = (
        (
            await session.execute(
                select(Observation)
                .where(Observation.indicator_id == ind.id)
                .order_by(Observation.observed_at.desc())
            )
        )
        .scalars()
        .all()
    )
    caps = (
        (
            await session.execute(
                select(Capture)
                .where(Capture.indicator_id == ind.id)
                .order_by(Capture.captured_at.desc())
            )
        )
        .scalars()
        .all()
    )
    alerts = (
        (
            await session.execute(
                select(Alert).where(Alert.indicator_id == ind.id).order_by(Alert.created_at.desc())
            )
        )
        .scalars()
        .all()
    )

    events: list[dict[str, object]] = []
    for o in obs:
        events.append(
            {
                "kind": "observation",
                "ts": o.observed_at.isoformat(),
                "source": o.source,
                "type": o.observation_type,
                "payload": o.payload,
            }
        )
    for c in caps:
        events.append(
            {
                "kind": "capture",
                "ts": c.captured_at.isoformat(),
                "http_status": c.http_status,
                "failure_code": c.failure_code,
                "final_url": c.final_url,
            }
        )
    for al in alerts:
        events.append(
            {
                "kind": "alert",
                "ts": al.created_at.isoformat(),
                "severity": al.severity,
                "title": al.title,
            }
        )
    events.sort(key=lambda e: str(e["ts"]), reverse=True)
    return {"indicator_id": str(ind.id), "events": events}


@router.post("/indicators/{indicator_id}/recollect", status_code=status.HTTP_202_ACCEPTED)
async def recollect_indicator(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="indicator:read", user=user, resource={"unit": ind.unit, "district": ind.district}
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    job_id = uuid4()
    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="indicator:recollect",
            object_ref=f"indicator:{ind.id}",
            details={"job_id": str(job_id), "canonical_value": ind.canonical_value},
        )
    return {"indicator_id": str(ind.id), "job_id": str(job_id), "status": "queued"}


async def _apply_verification(
    session: AsyncSession,
    *,
    assessment: Assessment,
    ind: Indicator,
    payload: VerificationSubmitRequest,
    user: UserPrincipal,
) -> dict[str, object]:
    before = {
        "verification_status": assessment.verification_status,
        "verified_by": assessment.verified_by,
        "fraud_category": assessment.fraud_category,
        "risk_score": assessment.risk_score,
    }

    rat = dict(assessment.rationale or {})
    snap = dict(rat.get("input_snapshot") or {})
    new_category = payload.final_category or assessment.fraud_category

    # Recompute score incorporating analyst-confirmed / rejected flags
    engine = RiskScoringEngine()
    recomputed = engine.score(snap) if snap else None
    updated_score = assessment.risk_score
    if recomputed is not None:
        overall_dict = recomputed.overall.model_dump(mode="json")
        if payload.confirmed_flags is not None or payload.rejected_flags is not None:
            conf_set = set(payload.confirmed_flags or [])
            rej_set = set(payload.rejected_flags or [])
            for fl in overall_dict["flags"]:
                if fl["id"] in rej_set:
                    fl["triggered"] = False
                elif fl["id"] in conf_set:
                    fl["applicable"] = True
                    fl["triggered"] = True
            app_w = sum(f["weight"] for f in overall_dict["flags"] if f["applicable"])
            trig_w = sum(
                f["weight"] for f in overall_dict["flags"] if f["applicable"] and f["triggered"]
            )
            updated_score = round((trig_w / app_w) * 100.0, 2) if app_w > 0 else 0.0
            overall_dict["percentage"] = updated_score
            overall_dict["weighted_score"] = trig_w
            overall_dict["applicable_weight_sum"] = app_w
            rat["overall"] = overall_dict
        else:
            updated_score = recomputed.overall.percentage
            rat["overall"] = overall_dict
        rat["final_level"] = (
            "critical"
            if updated_score >= 75
            else "high"
            if updated_score >= 50
            else "medium"
            if updated_score >= 25
            else "low"
        )

    rat["supporting_evidence_ids"] = payload.supporting_evidence_ids
    assessment.verification_status = payload.decision.value
    assessment.verified_by = user.user_id
    assessment.fraud_category = new_category
    assessment.risk_score = updated_score
    assessment.rationale = rat

    ver = Verification(
        id=uuid4(),
        assessment_id=assessment.id,
        verifier_id=user.user_id,
        decision=payload.decision.value,
        notes=payload.remarks,
    )
    session.add(ver)

    # HV-4 Benign propagation: flag linked indicators with review_suggested=True ONLY
    propagated_count = 0
    if payload.decision == VerificationStatus.BENIGN_FALSE_POSITIVE:
        linked_edges = (
            (
                await session.execute(
                    select(Edge).where(
                        (Edge.src_indicator_id == ind.id) | (Edge.dst_indicator_id == ind.id)
                    )
                )
            )
            .scalars()
            .all()
        )
        linked_ids = {
            (e.dst_indicator_id if e.src_indicator_id == ind.id else e.src_indicator_id)
            for e in linked_edges
        }
        if ind.cluster_id is not None:
            same_cluster = (
                (
                    await session.execute(
                        select(Indicator.id).where(
                            Indicator.cluster_id == ind.cluster_id, Indicator.id != ind.id
                        )
                    )
                )
                .scalars()
                .all()
            )
            linked_ids.update(same_cluster)
        for lid in linked_ids:
            session.add(
                Observation(
                    id=uuid4(),
                    indicator_id=lid,
                    source="benign_propagation",
                    observation_type="review_suggested",
                    payload={
                        "admiralty_grade": "A1",
                        "review_suggested": True,
                        "source_indicator_id": str(ind.id),
                        "reason": (
                            "Linked indicator marked benign_false_positive; "
                            "manual review suggested."
                        ),
                    },
                )
            )
            propagated_count += 1

    await session.commit()

    # Best-effort Temporal signal on verification
    if os.environ.get("TRACE_ENABLE_TEMPORAL_DISPATCH", "0") == "1":
        try:
            from temporalio.client import Client

            client = await Client.connect(os.environ.get("TRACE_TEMPORAL_ADDR", "temporal:7233"))
            handle = client.get_workflow_handle(f"manual-lookup-{ind.id}")
            await handle.signal(
                IndicatorWorkflow.human_verified,
                HumanVerificationSignal(
                    verifier_id=user.user_id,
                    decision=payload.decision.value,
                    final_category=new_category,
                    confirmed_flags=payload.confirmed_flags or [],
                    rejected_flags=payload.rejected_flags or [],
                    remarks=payload.remarks,
                ),
            )
        except Exception as exc:
            _LOGGER.warning("Best-effort Temporal verification signal skipped: %s", exc)

    after = {
        "verification_status": assessment.verification_status,
        "verified_by": assessment.verified_by,
        "fraud_category": assessment.fraud_category,
        "risk_score": assessment.risk_score,
        "review_suggested_propagated": propagated_count,
    }
    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="verification:submit",
            object_ref=f"assessment:{assessment.id}",
            details={"before": before, "after": after},
        )
    return {
        "verification_id": str(ver.id),
        "assessment_id": str(assessment.id),
        "indicator_id": str(ind.id),
        "verification_status": assessment.verification_status,
        "verified_by": assessment.verified_by,
        "fraud_category": assessment.fraud_category,
        "risk_score": assessment.risk_score,
        "review_suggested_propagated": propagated_count,
    }


@router.post("/verifications")
async def submit_verification(
    payload: VerificationSubmitRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Human verification workbench submission (HV-1..HV-6)."""
    assessment = (
        await session.execute(select(Assessment).where(Assessment.id == payload.assessment_id))
    ).scalar_one_or_none()
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")

    if not await opa.check_allow(
        action="assessment:verify",
        user=user,
        resource={"unit": assessment.unit, "district": assessment.district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    ind = await _load_indicator_or_404(session, assessment.indicator_id)
    return await _apply_verification(
        session, assessment=assessment, ind=ind, payload=payload, user=user
    )


@router.post("/verifications/bulk-benign")
async def bulk_verify_low_risk_benign(
    payload: BulkBenignRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Bulk verification restricted strictly to Low-risk (<25) items (HV-5)."""
    rows = (
        (await session.execute(select(Assessment).where(Assessment.id.in_(payload.assessment_ids))))
        .scalars()
        .all()
    )
    if len(rows) != len(set(payload.assessment_ids)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment(s) not found")

    for ass in rows:
        if not await opa.check_allow(
            action="assessment:verify",
            user=user,
            resource={"unit": ass.unit, "district": ass.district},
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")
        if ass.risk_score >= 25.0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Bulk verification rejected: assessment {ass.id} "
                    f"has risk_score={ass.risk_score} (>=25)"
                ),
            )

    results = []
    for ass in rows:
        ind = await _load_indicator_or_404(session, ass.indicator_id)
        results.append(
            await _apply_verification(
                session,
                assessment=ass,
                ind=ind,
                payload=VerificationSubmitRequest(
                    assessment_id=ass.id,
                    decision=VerificationStatus.BENIGN_FALSE_POSITIVE,
                    remarks=payload.remarks,
                ),
                user=user,
            )
        )
    return {"cleared_count": len(results), "items": results}


async def _render_and_store_notice_docs(
    session: AsyncSession,
    *,
    action: Action,
    ind: Indicator,
    assessment: Assessment,
    language: str,
    addressee_kind: str,
    justification_facts: str,
    compliance_hours: int,
    actor: str,
    include_bsa: bool,
    version_label: str,
) -> list[dict[str, object]]:
    templates = ensure_default_templates()
    store = WORMStore()

    domain_val = urlsplit(ind.canonical_value).hostname or ind.canonical_value
    addressee = resolve_addressee(addressee_kind, domain=domain_val, handle=ind.canonical_value)

    complaints = (
        (
            await session.execute(
                select(Complaint.external_ref)
                .join(Mention, Mention.complaint_id == Complaint.id)
                .where(Mention.indicator_id == ind.id)
            )
        )
        .scalars()
        .all()
    )
    cap = (
        (
            await session.execute(
                select(Capture)
                .where(Capture.indicator_id == ind.id)
                .order_by(Capture.captured_at.desc())
            )
        )
        .scalars()
        .first()
    )
    arts: Sequence[Artifact] = []
    if cap is not None:
        arts = (
            (await session.execute(select(Artifact).where(Artifact.capture_id == cap.id)))
            .scalars()
            .all()
        )

    evidence_hashes = ", ".join(a.sha256[:16] + "..." for a in arts[:5]) or "pending-capture-hash"
    cap_ts = cap.captured_at.astimezone(UTC).isoformat() if cap else datetime.now(UTC).isoformat()
    facts_text = justification_facts.strip() or (
        f"Verified fraud infrastructure ({assessment.fraud_category}) confirmed by "
        f"{assessment.verified_by} with risk score {assessment.risk_score}%."
    )

    now = datetime.now(UTC)
    context: dict[str, Any] = {
        "notice_no": f"TNCCW/{now:%Y}/{str(action.id)[:8].upper()}/{version_label}",
        "date": f"{now:%Y-%m-%d %H:%M UTC}",
        "issuing_officer": actor,
        "unit": f"{assessment.unit} ({assessment.district})",
        "addressee_name": f"{addressee.name} <{addressee.email}>",
        "addressee_role": addressee.role,
        "url": ind.canonical_value,
        "final_url": (cap.final_url if cap and cap.final_url else ind.canonical_value),
        "domain": domain_val,
        "handle": ind.canonical_value,
        "verified_category": assessment.fraud_category,
        "justification_template": (
            "Statutory direction under Section 79(3)(b) of the Information Technology Act, 2000 "
            "read with IT (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021."
        ),
        "justification_facts": facts_text,
        "complaint_refs": ", ".join(complaints) or f"INTERNAL-{str(ind.id)[:8]}",
        "capture_timestamps": cap_ts,
        "evidence_hashes": evidence_hashes,
        "evidence_annex_ref": f"ANNEX-{str(action.id)[:8].upper()}",
        "legal_provision": (
            "Section 79(3)(b), Information Technology Act, 2000 & Rule 3(1)(b)(d) IT Rules 2021"
        ),
        "compliance_deadline": (now + timedelta(hours=compliance_hours)).strftime(
            "%Y-%m-%d %H:%M UTC"
        ),
        "contact": "cybercell-notices@tnpolice.gov.in",
    }

    langs = ["en", "ta"] if language == "both" else [language]
    created_docs: list[dict[str, object]] = []
    for lang in langs:
        tpl_path = templates["sec79_en"] if lang == "en" else templates["sec79_ta"]
        docx_bytes = render_docx_from_template(tpl_path, context)
        pdf_bytes, pdf_engine = convert_docx_to_pdf(docx_bytes)

        for fmt_label, raw_bytes, ext in (
            (f"docx_{lang}", docx_bytes, "docx"),
            (f"pdf_{lang}", pdf_bytes, "pdf"),
        ):
            stored = store.write_bytes(raw_bytes, namespace="evidence", ext=ext)
            doc_row = Document(
                id=uuid4(),
                action_id=action.id,
                format=fmt_label,
                sha256=stored.sha256,
                storage_uri=stored.storage_uri,
                generated_by=actor,
            )
            session.add(doc_row)
            created_docs.append(
                {
                    "document_id": str(doc_row.id),
                    "format": fmt_label,
                    "sha256": stored.sha256,
                    "storage_uri": stored.storage_uri,
                    "pdf_engine": pdf_engine if ext == "pdf" else None,
                    "version": version_label,
                }
            )

    if include_bsa:
        bsa_ctx = {
            "certificate_no": f"BSA63/{now:%Y}/{str(action.id)[:8].upper()}/{version_label}",
            "date": f"{now:%Y-%m-%d %H:%M UTC}",
            "issuing_officer": actor,
            "unit": assessment.unit,
            "url": ind.canonical_value,
            "final_url": context["final_url"],
            "domain": domain_val,
            "capture_timestamps": cap_ts,
            "evidence_hashes": evidence_hashes,
            "storage_reference": f"WORM://{str(ind.id)[:8]}",
            "verifier_id": assessment.verified_by or actor,
        }
        bsa_docx = render_bsa_certificate_docx(templates["bsa2023_en"], bsa_ctx)
        stored_bsa = store.write_bytes(bsa_docx, namespace="evidence", ext="docx")
        bsa_row = Document(
            id=uuid4(),
            action_id=action.id,
            format="bsa2023_docx",
            sha256=stored_bsa.sha256,
            storage_uri=stored_bsa.storage_uri,
            generated_by=actor,
        )
        session.add(bsa_row)
        created_docs.append(
            {
                "document_id": str(bsa_row.id),
                "format": "bsa2023_docx",
                "sha256": stored_bsa.sha256,
                "storage_uri": stored_bsa.storage_uri,
                "version": version_label,
            }
        )

    return created_docs


@router.post("/actions/{indicator_id}/notice", status_code=status.HTTP_201_CREATED)
async def create_notice_draft(
    indicator_id: UUID,
    payload: NoticeDraftRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Create draft Section 79(3)(b) notice; strictly blocked if Pending or Whitelisted (NTC-2)."""
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="action:draft",
        user=user,
        resource={"unit": ind.unit, "district": ind.district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    assessment = (
        (
            await session.execute(
                select(Assessment)
                .where(Assessment.indicator_id == ind.id)
                .order_by(Assessment.created_at.desc())
            )
        )
        .scalars()
        .first()
    )
    if assessment is None or assessment.verification_status != VerificationStatus.CONFIRMED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Notice generation blocked: indicator assessment must be "
                "human-verified as 'confirmed'."
            ),
        )

    domain_val = (urlsplit(ind.canonical_value).hostname or ind.canonical_value).lower()
    active_wl = (
        await session.execute(
            select(WhitelistEntry).where(
                WhitelistEntry.domain == domain_val, WhitelistEntry.active.is_(True)
            )
        )
    ).scalar_one_or_none()
    is_whitelisted = (
        ind.is_whitelisted or assessment.whitelisted_conflict or (active_wl is not None)
    )
    if is_whitelisted and not payload.whitelist_override_approved:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Notice generation blocked: whitelisted domain requires explicit "
                "supervisor override."
            ),
        )

    action = Action(
        id=uuid4(),
        assessment_id=assessment.id,
        action_type="section_79_3_b_notice",
        status="draft",
        unit=assessment.unit,
        district=assessment.district,
    )
    session.add(action)
    await session.flush()

    try:
        docs = await _render_and_store_notice_docs(
            session,
            action=action,
            ind=ind,
            assessment=assessment,
            language=payload.language,
            addressee_kind=payload.addressee_kind,
            justification_facts=payload.justification_facts,
            compliance_hours=payload.compliance_hours,
            actor=user.user_id,
            include_bsa=payload.include_bsa_certificate,
            version_label="v1-draft",
        )
    except NoticeValidationError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="action:notice_draft",
            object_ref=f"action:{action.id}",
            details={
                "indicator_id": str(ind.id),
                "language": payload.language,
                "documents": docs,
            },
        )
    return {
        "action_id": str(action.id),
        "assessment_id": str(assessment.id),
        "indicator_id": str(ind.id),
        "status": action.status,
        "documents": docs,
    }


@router.post("/actions/{action_id}/approve")
async def approve_notice_action(
    action_id: UUID,
    payload: NoticeApproveRequest,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Approve draft notice -> Final with OPA four-eyes, recent auth & versioned docs (NTC-6)."""
    action = (
        await session.execute(select(Action).where(Action.id == action_id))
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Action not found")

    assessment = (
        await session.execute(select(Assessment).where(Assessment.id == action.assessment_id))
    ).scalar_one()
    ind = await _load_indicator_or_404(session, assessment.indicator_id)

    allowed = await opa.check_allow(
        action="notice:approve",
        user=user,
        resource={
            "unit": assessment.unit,
            "district": assessment.district,
            "verified_by": assessment.verified_by or "",
            "whitelisted_conflict": assessment.whitelisted_conflict or ind.is_whitelisted,
            "whitelist_override_approved": payload.whitelist_override_approved,
        },
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OPA policy denied notice approval (four-eyes / recent-auth / whitelist check)",
        )

    existing_docs = (
        (await session.execute(select(Document).where(Document.action_id == action.id)))
        .scalars()
        .all()
    )
    next_ver = f"v{len(existing_docs) + 1}-final"
    final_docs = await _render_and_store_notice_docs(
        session,
        action=action,
        ind=ind,
        assessment=assessment,
        language="both",
        addressee_kind="registrar",
        justification_facts=payload.final_remarks,
        compliance_hours=24,
        actor=user.user_id,
        include_bsa=True,
        version_label=next_ver,
    )
    action.status = "final"
    action.approved_by = user.user_id
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="notice:approve",
            object_ref=f"action:{action.id}",
            details={
                "verified_by": assessment.verified_by,
                "approved_by": user.user_id,
                "final_documents": final_docs,
            },
            ruleset_version=assessment.ruleset_version,
        )
    return {
        "action_id": str(action.id),
        "status": action.status,
        "approved_by": action.approved_by,
        "documents": final_docs,
    }


@router.get("/documents/{document_id}")
async def download_document(
    document_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> Response:
    """Download a hashed versioned notice/certificate DOCX or PDF with custody audit (NTC-6)."""
    row = (
        await session.execute(
            select(Document, Action.unit, Action.district)
            .join(Action, Document.action_id == Action.id)
            .where(Document.id == document_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    doc_row, unit, district = row

    if not await opa.check_allow(
        action="document:read",
        user=user,
        resource={"unit": unit, "district": district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    store = WORMStore()
    try:
        raw = store.read_verified(doc_row.storage_uri, doc_row.sha256)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="document:download",
            object_ref=f"document:{doc_row.id}",
            details={"sha256": doc_row.sha256, "format": doc_row.format},
        )
    is_pdf = "pdf" in doc_row.format.lower()
    media = (
        "application/pdf"
        if is_pdf
        else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    ext = "pdf" if is_pdf else "docx"
    return Response(
        content=raw,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{doc_row.id}.{ext}"'},
    )
