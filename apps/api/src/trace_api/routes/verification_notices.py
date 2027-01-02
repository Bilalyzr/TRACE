"""Human Verification Workbench (HV-1..6), FRD-C Record, and Notice Generation (NTC-1..8)."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import and_, column, func, select, table, text, true
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core.dispatch import enqueue, queue_review

from trace_api.audit import AuditService
from trace_api.auth import (
    OPAClient,
    get_current_user,
    get_opa_client,
    is_recent_auth,
    require_recent_auth,
)
from trace_api.compliance import (
    build_section_c_projection,
    evaluate_evidence_trust,
    resolve_investigation_binding,
    select_matching_blacklist_observation,
)
from trace_api.db.models import (
    Action,
    Alert,
    Artifact,
    Assessment,
    Capture,
    Complaint,
    ConfigVersion,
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
    PdfRendererUnavailableError,
    convert_docx_to_pdf,
    ensure_default_templates,
    render_bsa_certificate_docx,
    render_docx_from_template,
    resolve_addressee,
)
from trace_api.documents.templates import REQUIRED_APPENDIX_B_FIELDS
from trace_api.routes.evidence import capture_index, profile_for
from trace_api.services.ingest_service import _load_effective_whitelist, is_domain_whitelisted
from trace_domain import RegistryStatus, UserPrincipal, VerificationStatus
from trace_evidence import WORMStore
from trace_scoring import RiskScoringEngine

router = APIRouter(prefix="/v1", tags=["verification-notices"])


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
    compliance_hours: int = Field(default=24, ge=1, le=720)


Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=1000)]


class OverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Reason
    verification_id: UUID


class NoticeApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    final_remarks: Reason
    version: UUID


async def _load_indicator_or_404(session: AsyncSession, indicator_id: UUID) -> Indicator:
    ind = (
        await session.execute(select(Indicator).where(Indicator.id == indicator_id))
    ).scalar_one_or_none()
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found")
    return ind


async def _review_categories(session: AsyncSession) -> list[str]:
    config = await session.scalar(
        select(ConfigVersion)
        .where(ConfigVersion.config_type == "categories")
        .order_by(ConfigVersion.published_at.desc(), ConfigVersion.id.desc())
        .limit(1)
    )
    return [
        str(item["id"]).strip()
        for item in (config.payload.get("categories", []) if config else [])
        if isinstance(item, dict) and item.get("id")
    ]


@router.get("/indicators/{indicator_id}")
async def get_consolidated_indicator_record(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Return exact FRD-C Consolidated Output Record (PRD Sec 6.4, RPT-1)."""
    ind = await _load_indicator_or_404(session, indicator_id)
    is_hq = user.unit == "hq" and user.district == "statewide"
    opa_resource = {"unit": ind.unit, "district": ind.district}
    allowed_ind = await opa.check_allow(action="indicator:read", user=user, resource=opa_resource)
    is_shared_read_only = False
    if not allowed_ind and not is_hq:
        from trace_api.services.registry_service import indicator_has_in_scope_complaint

        if await indicator_has_in_scope_complaint(
            session, indicator_id=ind.id, unit=user.unit, district=user.district
        ):
            opa_resource = {"unit": user.unit, "district": user.district}
            allowed_ind = await opa.check_allow(
                action="indicator:read", user=user, resource=opa_resource
            )
            is_shared_read_only = allowed_ind
    if not allowed_ind:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    comp_query = (
        select(
            func.coalesce(func.nullif(Complaint.ncrp_id, ""), Complaint.external_ref),
            Mention.input_url,
        )
        .join(Mention, Mention.complaint_id == Complaint.id)
        .where(
            Mention.indicator_id == ind.id,
            Mention.is_victim_pii.is_(False),
            Mention.mention_role != "victim",
        )
        .order_by(Mention.created_at, Mention.id)
    )
    if not is_hq:
        comp_query = comp_query.where(
            Complaint.unit == user.unit,
            Complaint.district == user.district,
        )
    links = (await session.execute(comp_query)).all()
    complaints = list(dict.fromkeys(ref for ref, _ in links))
    if is_shared_read_only:
        domain_val = urlsplit(ind.canonical_value).hostname or ind.canonical_value
        return {
            "indicator_id": str(ind.id),
            "complaint_ids": list(dict.fromkeys(complaints)),
            "url": ind.canonical_value,
            "final_url": None,
            "domain": domain_val,
            "registry_status": ind.registry_status,
            "blacklist_status": ind.blacklist_status,
            "shared_across_districts": True,
            "evidence_available": False,
            "evidence_status": "unauthorized_role",
            "human_verification_status": "pending",
            "action_recommended": "verify",
            "notice_blockers": ["cross_district_shared_read_only"],
        }
    latest_ass = (
        (
            await session.execute(
                select(Assessment)
                .where(Assessment.indicator_id == ind.id)
                .order_by(Assessment.created_at.desc(), Assessment.id.desc())
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    binding = await resolve_investigation_binding(session, indicator=ind, assessment=latest_ass)
    bound_cap = binding.bound_capture
    latest_cap = binding.latest_capture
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
    can_read_evidence = await opa.check_allow(
        action="evidence:read",
        user=user,
        resource={"unit": ind.unit, "district": ind.district},
    )
    ev_trust = await evaluate_evidence_trust(
        session,
        indicator_id=ind.id,
        bound_capture=bound_cap,
        latest_capture=latest_cap,
        authorized=can_read_evidence,
    )
    latest_ver: Verification | None = None
    if latest_ass is not None:
        latest_ver = (
            (
                await session.execute(
                    select(Verification)
                    .where(Verification.assessment_id == latest_ass.id)
                    .order_by(Verification.verified_at.desc(), Verification.id.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )

    state = await _state(session, ind, latest_ass, user)
    review_suggested = any(
        bool((o.payload or {}).get("review_suggested"))
        for o in observations
        if o.observation_type == "review_suggested"
    )
    bl_obs, bl_source = select_matching_blacklist_observation(observations, ind.blacklist_status)
    projection = build_section_c_projection(
        indicator=ind,
        complaint_ids=complaints,
        input_url=next((url for _, url in links if url), None),
        assessment=latest_ass,
        verification=latest_ver,
        binding=binding,
        ev_trust=ev_trust,
        observations=observations,
        blacklist_obs=bl_obs,
        blacklist_source=bl_source,
        notice_blocked=bool(state["blockers"]),
    )
    return {
        **projection,
        "review_categories": await _review_categories(session),
        **state,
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
        rows = (
            await session.execute(
                select(Artifact.id, Artifact.artifact_type, Artifact.sha256).where(
                    Artifact.capture_id == c.id
                )
            )
        ).all()
        profiles = sorted({profile for row in rows if (profile := profile_for(row.artifact_type))})
        events.append(
            {
                "kind": "capture",
                "capture_id": str(c.id),
                "profiles": profiles,
                "artifact_refs": [ref for row in rows for ref in (str(row.id), row.sha256)],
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


@router.get("/indicators/{indicator_id}/operations")
async def indicator_operations(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> list[dict[str, Any]]:
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="indicator:read", user=user, resource={"unit": ind.unit, "district": ind.district}
    ):
        raise HTTPException(403, "OPA policy denied")
    if (user.unit, user.district) not in {(ind.unit, ind.district), ("hq", "statewide")}:
        raise HTTPException(403, "Outside scope")
    rows = await session.execute(
        text("""SELECT o.id AS operation_id,o.batch_id,o.state,o.provenance,
        o.attempts,o.created_at,o.error_code,o.capture_id,o.assessment_id,
        j.job_id,j.subject,j.received_at,j.error_code AS job_error
        FROM workflow_operation o LEFT JOIN enclave_job j ON j.operation_id=o.id
        WHERE o.indicator_id=:iid ORDER BY o.created_at DESC LIMIT 100"""),
        {"iid": ind.id},
    )
    return [dict(r) for r in rows.mappings()]


@router.post("/indicators/{indicator_id}/recollect", status_code=status.HTTP_202_ACCEPTED)
async def recollect_indicator(
    indicator_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="indicator:collect", user=user, resource={"unit": ind.unit, "district": ind.district}
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    if (user.unit, user.district) not in {(ind.unit, ind.district), ("hq", "statewide")}:
        raise HTTPException(403, "Outside scope")
    suffixes, wl_domains = await _load_effective_whitelist(session)
    if (
        ind.is_whitelisted
        or ind.indicator_type not in ("url", "domain")
        or is_domain_whitelisted(ind.canonical_value, suffixes=suffixes, domains=wl_domains)
    ):
        raise HTTPException(409, "Indicator blocked from collection")
    job_id = await enqueue(session, ind.id, "recollect")
    await session.commit()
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
    state = await session.scalar(
        text("""SELECT state FROM workflow_operation
        WHERE assessment_id=:aid FOR UPDATE"""),
        dict(aid=assessment.id),
    )
    if state and state != "review":
        raise HTTPException(409, "Operation is no longer awaiting review")
    # Older records have no workflow row to lock. Serialize their decisions too.
    await session.refresh(assessment, with_for_update=True)
    request = payload.model_dump(mode="json")
    for field in ("confirmed_flags", "rejected_flags", "supporting_evidence_ids"):
        request[field] = sorted(set(request[field] or []))
    fingerprint = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    duplicate = await session.scalar(
        select(Verification.id)
        .where(
            Verification.assessment_id == assessment.id,
            Verification.verifier_id == user.user_id,
            Verification.review_snapshot["request_sha256"].astext == fingerprint,
        )
        .limit(1)
    )
    if duplicate:
        raise HTTPException(409, "This review has already been recorded")
    before = {
        "verification_status": assessment.verification_status,
        "verified_by": assessment.verified_by,
        "fraud_category": assessment.fraud_category,
        "risk_score": assessment.risk_score,
    }

    if payload.decision == VerificationStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Verification decision cannot be 'pending'.",
        )
    rat = dict(assessment.rationale or {})
    snap = dict(rat.get("input_snapshot") or {})
    payment = snap.get("payment") or {}
    source = payment.get("gateway_unauthorised_source")
    has_source = isinstance(source, str) and bool(source.strip())
    if "P08" in request["confirmed_flags"] and not has_source:
        raise HTTPException(422, "P08 requires a documented gateway authorization source")
    prior_flags = (rat.get("overall") or {}).get("flags") or []
    legacy_p08 = not has_source and any(
        f.get("id") == "P08" and f.get("triggered") for f in prior_flags
    )
    new_category = payload.final_category or assessment.fraud_category
    if payload.final_category:
        from trace_agents import load_fraud_categories

        allowed_cats = {c.id for c in load_fraud_categories()}
        allowed_cats.update(await _review_categories(session))
        if allowed_cats and payload.final_category not in allowed_cats:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown fraud category: {payload.final_category}",
            )

    # Recompute score incorporating analyst-confirmed / rejected flags & active DB ruleset
    from trace_scoring import RiskLevel, parse_ruleset_yaml

    active_cv: ConfigVersion | None = None
    if assessment.ruleset_version:
        active_cv = (
            (
                await session.execute(
                    select(ConfigVersion)
                    .where(
                        ConfigVersion.config_type.in_(("ruleset", "rulesets")),
                        ConfigVersion.version_tag == assessment.ruleset_version,
                    )
                    .order_by(ConfigVersion.published_at.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )
    if active_cv is None and not assessment.ruleset_version:
        active_cv = (
            (
                await session.execute(
                    select(ConfigVersion)
                    .where(ConfigVersion.config_type.in_(("ruleset", "rulesets")))
                    .order_by(ConfigVersion.published_at.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )
    active_yaml = (active_cv.payload or {}).get("yaml_content") if active_cv is not None else None
    engine = (
        RiskScoringEngine(parse_ruleset_yaml(active_yaml))
        if isinstance(active_yaml, str) and active_yaml.strip()
        else RiskScoringEngine()
    )
    # Validate flag IDs strictly against the original reviewed assessment & active ruleset (P0.4).
    known_flag_ids: set[str] = {
        str(f["id"])
        for grp in ("overall", "payment")
        for f in (rat.get(grp) or {}).get("flags", [])
        if isinstance(f, dict) and f.get("id")
    }
    known_flag_ids.update(r.id for r in engine.ruleset.rules)
    conf_list = list(payload.confirmed_flags or [])
    rej_list = list(payload.rejected_flags or [])
    overlap_flags = set(conf_list) & set(rej_list)
    if overlap_flags:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Conflicting flag selections: {sorted(overlap_flags)}",
        )
    unknown_flags = (set(conf_list) | set(rej_list)) - known_flag_ids
    if unknown_flags:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown flag ID(s) for reviewed assessment: {sorted(unknown_flags)}",
        )

    # Validate supporting_evidence_ids against the investigation's bound capture/artifacts (P0.4).
    binding = await resolve_investigation_binding(session, indicator=ind, assessment=assessment)
    bound_cap_id: UUID | None = binding.bound_capture.id if binding.bound_capture else None
    if payload.supporting_evidence_ids:
        valid_ev_refs: set[str] = set()
        if binding.bound_capture is not None:
            valid_ev_refs.add(str(binding.bound_capture.id))
            cap_arts = (
                await session.scalars(
                    select(Artifact).where(Artifact.capture_id == binding.bound_capture.id)
                )
            ).all()
            for a in cap_arts:
                valid_ev_refs.add(str(a.id))
                valid_ev_refs.add(a.sha256)
        invalid_refs = [ref for ref in payload.supporting_evidence_ids if ref not in valid_ev_refs]
        if invalid_refs:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "Invalid supporting evidence reference(s) not belonging to bound capture: "
                    f"{invalid_refs}"
                ),
            )

    recomputed = engine.score(snap) if snap else None
    updated_score = assessment.risk_score
    flags_edited = bool(conf_list or rej_list)
    same_ruleset = (
        not assessment.ruleset_version or assessment.ruleset_version == engine.ruleset.version
    )
    if recomputed is not None and (flags_edited or (same_ruleset and not legacy_p08)):
        overall_dict = recomputed.overall.model_dump(mode="json")
        if flags_edited:
            conf_set = set(payload.confirmed_flags or [])
            rej_set = set(payload.rejected_flags or [])
            for fl in overall_dict["flags"]:
                if fl["id"] in rej_set:
                    fl["triggered"] = False
                elif fl["id"] in conf_set:
                    fl["applicable"] = True
                    fl["triggered"] = True
                elif fl["id"] == "P08" and legacy_p08:
                    fl.update(next(f for f in prior_flags if f.get("id") == "P08"))
            app_flags = [f for f in overall_dict["flags"] if f["applicable"]]
            trig_flags = [f for f in app_flags if f["triggered"]]
            app_w = sum(f["weight"] for f in app_flags)
            trig_w = sum(f["weight"] for f in trig_flags)
            updated_score = round((trig_w / app_w) * 100.0, 2) if app_w > 0 else 0.0
            overall_dict["applicable_count"] = len(app_flags)
            overall_dict["triggered_count"] = len(trig_flags)
            overall_dict["insufficient_evidence"] = app_w == 0
            overall_dict["percentage"] = updated_score
            overall_dict["raw_percentage"] = (
                round((len(trig_flags) / len(app_flags)) * 100.0, 2) if app_flags else 0.0
            )
            overall_dict["weighted_score"] = trig_w
            overall_dict["applicable_weight_sum"] = app_w
            rat["overall"] = overall_dict

            pay_flags_all = [f for f in overall_dict["flags"] if f.get("group") == "payment"]
            pay_app = [f for f in pay_flags_all if f["applicable"]]
            pay_trig = [f for f in pay_app if f["triggered"]]
            pay_app_w = sum(f["weight"] for f in pay_app)
            pay_trig_w = sum(f["weight"] for f in pay_trig)
            pay_pct = round((pay_trig_w / pay_app_w) * 100.0, 2) if pay_app_w > 0 else 0.0
            rat["payment"] = {
                **dict(rat.get("payment") or {}),
                "flags": pay_flags_all,
                "applicable_count": len(pay_app),
                "triggered_count": len(pay_trig),
                "weighted_score": pay_trig_w,
                "applicable_weight_sum": pay_app_w,
                "insufficient_evidence": pay_app_w == 0,
                "percentage": pay_pct,
                "raw_percentage": (
                    round((len(pay_trig) / len(pay_app)) * 100.0, 2) if pay_app else 0.0
                ),
            }
        else:
            updated_score = recomputed.overall.percentage
            rat["overall"] = overall_dict
            rat["payment"] = recomputed.payment.model_dump(mode="json")
        if overall_dict.get("insufficient_evidence"):
            rat["final_level"] = "unknown"
        else:
            t_med = engine.ruleset.levels.get(RiskLevel.MEDIUM, 25.0)
            t_high = engine.ruleset.levels.get(RiskLevel.HIGH, 50.0)
            t_crit = engine.ruleset.levels.get(RiskLevel.CRITICAL, 75.0)
            threshold_level = (
                "critical"
                if updated_score >= t_crit
                else "high"
                if updated_score >= t_high
                else "medium"
                if updated_score >= t_med
                else "low"
            )
            _rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            override_level = recomputed.final_level.value if recomputed.overrides_applied else "low"
            rat["final_level"] = (
                override_level
                if _rank.get(override_level, 0) > _rank.get(threshold_level, 0)
                else threshold_level
            )

    rat["supporting_evidence_ids"] = list(dict.fromkeys(payload.supporting_evidence_ids))
    # Preserve AI website_type (C05) and fraud_type (C06); store human decision separately.
    rat["human_verified_category"] = new_category
    if payload.decision == VerificationStatus.BENIGN_FALSE_POSITIVE:
        rat["recommended_action"] = "none"
    elif payload.decision in (
        VerificationStatus.REJECTED,
        VerificationStatus.REQUIRES_FURTHER_EXAMINATION,
    ):
        rat["recommended_action"] = "verify"
    elif payload.decision == VerificationStatus.CONFIRMED:
        eff_level = str(rat.get("final_level") or "low").lower()
        blocked_notice = bool(
            assessment.whitelisted_conflict
            or ind.is_whitelisted
            or (recomputed is not None and recomputed.notice_blocked)
        )
        if eff_level in ("high", "critical") and not blocked_notice:
            rat["recommended_action"] = "notice"
        elif eff_level == "unknown":
            rat["recommended_action"] = "verify"
        else:
            rat["recommended_action"] = "monitor"

    assessment.verification_status = payload.decision.value
    assessment.verified_by = user.user_id
    assessment.fraud_category = new_category
    assessment.risk_score = updated_score
    assessment.rationale = rat
    if assessment.capture_id is None and bound_cap_id is not None:
        assessment.capture_id = bound_cap_id

    ver = Verification(
        id=uuid4(),
        assessment_id=assessment.id,
        capture_id=bound_cap_id,
        verifier_id=user.user_id,
        decision=payload.decision.value,
        notes=payload.remarks,
        review_snapshot={
            "request_sha256": fingerprint,
            "ruleset_version": assessment.ruleset_version,
            "before": before,
            "final_category": new_category,
            "risk_score": updated_score,
            "prior_triggered_flags": [f["id"] for f in prior_flags if f.get("triggered")],
            "confirmed_flags": request["confirmed_flags"],
            "rejected_flags": request["rejected_flags"],
            "supporting_evidence_ids": request["supporting_evidence_ids"],
            "legacy_p08": legacy_p08,
        },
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

    await queue_review(
        session,
        assessment.id,
        {
            "verifier_id": user.user_id,
            "decision": payload.decision.value,
            "final_category": new_category,
            "confirmed_flags": payload.confirmed_flags or [],
            "rejected_flags": payload.rejected_flags or [],
            "remarks": payload.remarks,
        },
    )
    await session.commit()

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
        final_lvl = str((ass.rationale or {}).get("final_level") or "low").lower()
        if ass.risk_score >= 25.0 or ass.whitelisted_conflict or final_lvl != "low":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Bulk verification rejected: assessment {ass.id} "
                    f"has risk_score={ass.risk_score}, final_level={final_lvl}, "
                    f"whitelisted_conflict={ass.whitelisted_conflict}"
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


def _fields(context: dict[str, Any]) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for field in REQUIRED_APPENDIX_B_FIELDS:
        value = str(context.get(field) or "").strip().casefold()
        bad = (
            value
            in {"", "none", "dummy", "unknown", "n/a", "pending", "tbd", "-", "placeholder", "null"}
            or "{{" in value
            or "}}" in value
            or (field == "addressee_name" and (".invalid" in value or "<>" in value))
        )
        result.append(
            {"field": field, "ok": not bad, "reason": "missing_or_unresolved" if bad else None}
        )
    return result


async def _resolve_notice(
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
) -> dict[str, Any]:
    domain_val = urlsplit(ind.canonical_value).hostname or ind.canonical_value
    obs_rows = (
        (
            await session.execute(
                select(Observation)
                .where(Observation.indicator_id == ind.id)
                .order_by(Observation.observed_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    rdap_reg = ""
    rdap_email = ""
    asn_val = ""
    for ob in obs_rows:
        pl = ob.payload or {}
        if not rdap_reg and pl.get("registrar"):
            rdap_reg = str(pl["registrar"])
        if not rdap_email and pl.get("registrar_abuse_email"):
            rdap_email = str(pl["registrar_abuse_email"])
        if not asn_val and pl.get("hosting_asn"):
            asn_val = str(pl["hosting_asn"])
    addressee = resolve_addressee(
        addressee_kind,
        domain=domain_val,
        handle=ind.canonical_value,
        rdap_registrar=rdap_reg,
        rdap_abuse_email=rdap_email,
        asn=asn_val,
    )

    complaints = (
        (
            await session.execute(
                select(func.coalesce(func.nullif(Complaint.ncrp_id, ""), Complaint.external_ref))
                .distinct()
                .join(Mention, Mention.complaint_id == Complaint.id)
                .where(
                    Mention.indicator_id == ind.id,
                    Complaint.unit == ind.unit,
                    Complaint.district == ind.district,
                    Mention.is_victim_pii.is_(False),
                    Mention.mention_role != "victim",
                )
            )
        )
        .scalars()
        .all()
    )
    latest = (
        (
            await session.execute(
                text("""SELECT state,assessment_id,capture_id
        FROM workflow_operation WHERE indicator_id=:iid AND monitor_id IS NULL
        ORDER BY created_at DESC LIMIT 1"""),
                {"iid": ind.id},
            )
        )
        .mappings()
        .first()
    )
    if latest and (latest.state != "completed" or latest.assessment_id != assessment.id):
        raise HTTPException(409, "Current collection requires successful verification")
    query = select(Capture).where(Capture.indicator_id == ind.id)
    if latest:
        query = query.where(Capture.id == latest.capture_id)
    elif assessment.capture_id is not None:
        query = query.where(Capture.id == assessment.capture_id)
    cap = (await session.execute(query.order_by(Capture.captured_at.desc()))).scalars().first()
    arts: Sequence[Artifact] = []
    if cap is not None:
        arts = (
            (await session.execute(select(Artifact).where(Artifact.capture_id == cap.id)))
            .scalars()
            .all()
        )

    if not complaints or not cap or not arts:
        raise HTTPException(409, "Capture and evidence required")
    if cap.failure_code:
        raise HTTPException(409, "Successful website capture required for a notice")
    if latest:
        import asyncio

        from trace_worker_core.durable_bridge import verify_capture

        from trace_domain import CollectResult

        job = (
            (
                await session.execute(
                    text(
                        "SELECT j.result,j.signer FROM enclave_job j "
                        "JOIN workflow_operation o ON o.id=j.operation_id "
                        "WHERE j.job_id=:jid AND o.assessment_id=:aid"
                    ),
                    {"jid": cap.job_id, "aid": assessment.id},
                )
            )
            .mappings()
            .first()
        )
        if not job or job.signer not in os.environ.get(
            "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", ""
        ).lower().replace(" ", "").split(","):
            raise HTTPException(409, "Capture signer unavailable")
        try:
            result = CollectResult.model_validate(job.result)
            manifest, _ = await asyncio.to_thread(verify_capture, WORMStore(), result, job.signer)
            expected = {(a.artifact_type, a.sha256, a.storage_key) for a in manifest.artefacts}
            expected.add(("manifest", str(result.manifest_sha256), str(result.manifest_uri)))
            if manifest.capture_id != cap.id or expected != {
                (a.artifact_type, a.sha256, a.storage_uri) for a in arts
            }:
                raise ValueError("Evidence index mismatch")
        except Exception as exc:
            raise HTTPException(409, "Evidence integrity check failed") from exc
    try:
        index = await capture_index(session, cap)
    except Exception as exc:
        raise HTTPException(409, "Capture signature or integrity unavailable") from exc
    evidence_hashes = ", ".join(a["sha256"] for a in index["artifacts"])
    cap_ts = cap.captured_at.astimezone(UTC).isoformat() if cap else datetime.now(UTC).isoformat()
    facts_text = justification_facts.strip()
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
        "complaint_refs": ", ".join(complaints),
        "capture_timestamps": cap_ts,
        "evidence_hashes": evidence_hashes,
        "evidence_annex_ref": f"ANNEX-{str(action.id)[:8].upper()}",
        "_capture_index": index,
        "legal_provision": (
            "Section 79(3)(b), Information Technology Act, 2000 & Rule 3(1)(b)(d) IT Rules 2021"
        ),
        "compliance_deadline": (now + timedelta(hours=compliance_hours)).strftime(
            "%Y-%m-%d %H:%M UTC"
        ),
        "contact": "cybercell-notices@tnpolice.gov.in",
    }

    return context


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
    version: UUID,
) -> list[dict[str, object]]:
    templates_dir_env = os.environ.get("TRACE_TEMPLATES_DIR")
    try:
        templates = ensure_default_templates(
            Path(templates_dir_env) if templates_dir_env else None,
            require_existing=True,
        )
    except FileNotFoundError as exc:
        raise NoticeValidationError(str(exc)) from exc
    store = WORMStore()

    context = await _resolve_notice(
        session,
        action=action,
        ind=ind,
        assessment=assessment,
        language=language,
        addressee_kind=addressee_kind,
        justification_facts=justification_facts,
        compliance_hours=compliance_hours,
        actor=actor,
        include_bsa=include_bsa,
        version_label=version_label,
    )
    if not all(item["ok"] for item in _fields(context)):
        raise HTTPException(422, "Invalid mandatory notice fields")
    now = datetime.now(UTC)
    domain_val = context["domain"]
    cap_ts = context["capture_timestamps"]
    evidence_hashes = context["evidence_hashes"]
    langs = ["en", "ta"] if language == "both" else [language]
    is_draft = version_label.endswith("draft")

    # Render and validate ALL documents in memory before writing any WORM file or DB row.
    pending_blobs: list[tuple[str, bytes, str, str | None]] = []
    for lang in langs:
        tpl_path = templates["sec79_en"] if lang == "en" else templates["sec79_ta"]
        docx_bytes = render_docx_from_template(
            tpl_path, context, is_draft=is_draft, draft_language=lang
        )
        pdf_bytes, pdf_engine = convert_docx_to_pdf(docx_bytes)
        if not pdf_bytes.startswith(b"%PDF") or len(pdf_bytes) < 100:
            raise PdfRendererUnavailableError(
                f"Rendered PDF for language '{lang}' failed structural validation"
            )
        pending_blobs.append((f"docx_{lang}", docx_bytes, "docx", None))
        pending_blobs.append((f"pdf_{lang}", pdf_bytes, "pdf", pdf_engine))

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
        bsa_docx = render_bsa_certificate_docx(
            templates["bsa2023_en"], bsa_ctx, is_draft=is_draft, draft_language="en"
        )
        pending_blobs.append(("bsa2023_docx", bsa_docx, "docx", None))

    created_docs: list[dict[str, object]] = []
    for fmt_label, raw_bytes, ext, engine_label in pending_blobs:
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
        item: dict[str, object] = {
            "document_id": str(doc_row.id),
            "format": fmt_label,
            "sha256": stored.sha256,
            "version": version_label,
        }
        if ext == "pdf":
            item["pdf_engine"] = engine_label
        created_docs.append(item)

    annex = {
        "schema": "trace-evidence-annex-v1",
        "action_id": str(action.id),
        "version": str(version),
        "assessment_id": str(assessment.id),
        "reference": context["evidence_annex_ref"],
        "capture": context["_capture_index"],
        "documents": created_docs.copy(),
    }
    stored_annex = store.write_bytes(
        json.dumps(annex, sort_keys=True, indent=2).encode(), namespace="evidence", ext="json"
    )
    annex_row = Document(
        id=uuid4(),
        action_id=action.id,
        format="annex_json",
        sha256=stored_annex.sha256,
        storage_uri=stored_annex.storage_uri,
        generated_by=actor,
    )
    session.add(annex_row)
    created_docs.append(
        {
            "document_id": str(annex_row.id),
            "format": annex_row.format,
            "sha256": stored_annex.sha256,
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
                .order_by(Assessment.created_at.desc(), Assessment.id.desc())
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

    if assessment.fraud_category in ("benign_legitimate", "suspicious_undetermined"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Notice generation blocked: category '{assessment.fraud_category}' "
                "is not eligible for takedown notice."
            ),
        )

    await session.refresh(assessment, with_for_update=True)
    state = await _state(session, ind, assessment, user)
    if state["blockers"]:
        raise HTTPException(403, f"Notice blocked: {', '.join(state['blockers'])}")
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

    version = uuid4()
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
            version=version,
        )
    except NoticeValidationError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except PdfRendererUnavailableError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except HTTPException:
        await session.rollback()
        raise

    await session.execute(
        text("""INSERT INTO notice_snapshot
    (action_id,version,assessment_id,verification_id,override_id,documents)
    VALUES (:id,:version,:aid,:vid,:oid,CAST(:docs AS jsonb))"""),
        {
            "id": action.id,
            "version": version,
            "aid": assessment.id,
            "vid": state["verification_id"],
            "oid": state["override_id"],
            "docs": json.dumps(docs),
        },
    )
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
        "version": str(version),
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
        await session.execute(select(Action).where(Action.id == action_id).with_for_update())
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Action not found")

    if action.status != "draft":
        raise HTTPException(409, "Already decided")
    assessment = await session.get(Assessment, action.assessment_id, with_for_update=True)
    if not assessment or (action.unit, action.district) != (assessment.unit, assessment.district):
        raise HTTPException(409, "Invalid assessment")
    ind = await _load_indicator_or_404(session, assessment.indicator_id)
    state = await _state(session, ind, assessment, user)
    if (
        not is_recent_auth(user)
        or user.user_id == assessment.verified_by
        or not await opa.check_allow(
            action="notice:approve",
            user=user,
            resource={
                "unit": assessment.unit,
                "district": assessment.district,
                "verified_by": assessment.verified_by or "",
                "whitelisted_conflict": state["is_whitelisted"],
                "whitelist_override_approved": bool(state["override_id"]),
            },
        )
    ):
        raise HTTPException(403, "Independent recent authorization required")
    snapshot = await _snapshot(session, action.id)
    if (
        state["blockers"]
        or snapshot["version"] != payload.version
        or snapshot["assessment_id"] != assessment.id
        or snapshot["verification_id"] != state["verification_id"]
        or snapshot["override_id"] != state["override_id"]
    ):
        raise HTTPException(409, "Stale draft")
    final_docs = snapshot["documents"]
    rows = (
        await session.scalars(
            select(Document).where(Document.action_id == action.id).with_for_update()
        )
    ).all()
    if any(not r.generated_by or r.generated_by == user.user_id for r in rows):
        raise HTTPException(403, "Approval requires an officer independent of the drafter")
    if not rows or {(str(r.id), r.format, r.sha256) for r in rows} != {
        (d["document_id"], d["format"], d["sha256"]) for d in final_docs
    }:
        raise HTTPException(409, "Draft changed")
    store = WORMStore()
    for row in rows:
        try:
            store.read_verified(row.storage_uri, row.sha256)
        except (ValueError, OSError) as exc:
            raise HTTPException(409, "Draft integrity failure") from exc
    annex_row = next((r for r in rows if r.format == "annex_json"), None)
    if not annex_row:
        raise HTTPException(409, "Recreate draft with evidence annex")
    try:
        annex = json.loads(store.read_verified(annex_row.storage_uri, annex_row.sha256))
        capture = await session.get(Capture, UUID(annex["capture"]["capture_id"]))
        if (
            not capture
            or capture.indicator_id != ind.id
            or annex["version"] != str(payload.version)
            or annex["action_id"] != str(action.id)
            or annex["assessment_id"] != str(assessment.id)
            or annex["documents"] != [d for d in final_docs if d["format"] != "annex_json"]
            or annex["capture"] != await capture_index(session, capture)
        ):
            raise ValueError("Annex changed")
    except Exception as exc:
        raise HTTPException(409, "Annex integrity failure") from exc
    await session.refresh(ind, with_for_update=True)
    if await _state(session, ind, assessment, user) != state:
        raise HTTPException(409, "Review state changed")
    if not is_recent_auth(user):
        raise HTTPException(403, "Reauthenticate")
    await _record(session, assessment, user, action.id, payload.final_remarks)
    action.status = "final"
    action.approved_by = user.user_id
    if not ind.is_whitelisted:
        ind.registry_status = RegistryStatus.PREVIOUSLY_ACTIONED.value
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
        "version": str(payload.version),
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

    if (user.unit, user.district) not in {
        (unit, district),
        ("hq", "statewide"),
    } or not await opa.check_allow(
        action="document:read",
        user=user,
        resource={"unit": unit, "district": district},
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    store = WORMStore()
    try:
        raw = store.read_verified(doc_row.storage_uri, doc_row.sha256)
    except (ValueError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Document integrity failure"
        ) from exc

    snapshot = await _snapshot(session, doc_row.action_id)
    if not any(
        d["document_id"] == str(doc_row.id)
        and d["sha256"] == doc_row.sha256
        and d["format"] == doc_row.format
        for d in snapshot["documents"]
    ):
        raise HTTPException(409, "Document does not match the saved draft")
    if doc_row.format == "annex_json":
        try:
            annex = json.loads(raw)
            if (
                annex["version"] != str(snapshot["version"])
                or annex["action_id"] != str(doc_row.action_id)
                or annex["assessment_id"] != str(snapshot["assessment_id"])
                or annex["documents"]
                != [d for d in snapshot["documents"] if d["format"] != "annex_json"]
            ):
                raise ValueError("Annex version mismatch")
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(409, "Annex version integrity failure") from exc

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
    if doc_row.format == "annex_json":
        media, ext = "application/json", "json"
    return Response(
        content=raw,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{doc_row.id}.{ext}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def _verification(session: AsyncSession, assessment: Assessment) -> UUID | None:
    if assessment.verification_status != "confirmed" or not assessment.verified_by:
        return None
    latest = await session.scalar(
        select(Verification)
        .where(Verification.assessment_id == assessment.id)
        .order_by(Verification.verified_at.desc(), Verification.id.desc())
        .limit(1)
    )

    if latest and latest.verifier_id == assessment.verified_by and latest.decision == "confirmed":
        return latest.id
    return None


async def _record(
    session: AsyncSession,
    assessment: Assessment,
    user: UserPrincipal,
    action_id: UUID | None,
    reason: str,
) -> None:
    vid = await _verification(session, assessment)
    if not vid or user.user_id == assessment.verified_by:
        raise HTTPException(403, "Independent decision on confirmed verification required")
    await session.execute(
        text("""INSERT INTO notice_decision
        (assessment_id,action_id,verification_id,verifier,approver,reason)
        VALUES (:aid,:action,:vid,:verifier,:actor,:reason)"""),
        {
            "aid": assessment.id,
            "action": action_id,
            "vid": vid,
            "verifier": assessment.verified_by,
            "actor": user.user_id,
            "reason": reason,
        },
    )


@router.post("/assessments/{assessment_id}/whitelist-override")
async def approve_override(
    assessment_id: UUID,
    payload: OverrideRequest,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, bool]:
    assessment = await session.get(Assessment, assessment_id, with_for_update=True)
    if (
        not assessment
        or assessment.verification_status != "confirmed"
        or not is_recent_auth(user)
        or user.user_id == assessment.verified_by
        or not await opa.check_allow(
            action="notice:override",
            user=user,
            resource={
                "unit": assessment.unit,
                "district": assessment.district,
                "verified_by": assessment.verified_by or "",
            },
        )
    ):
        raise HTTPException(403, "Override denied")
    ind = await _load_indicator_or_404(session, assessment.indicator_id)
    state = await _state(session, ind, assessment, user)
    if (
        not state["is_whitelisted"]
        or state["override_id"]
        or state["verification_id"] != payload.verification_id
        or state["blockers"] != ["whitelist"]
    ):
        raise HTTPException(409, "Override unavailable")
    await _record(session, assessment, user, None, payload.reason)
    await session.commit()
    return {"approved": True}


async def _state(
    session: AsyncSession, ind: Indicator, assessment: Assessment | None, user: UserPrincipal
) -> dict[str, Any]:
    scope = (ind.unit, ind.district)
    if (user.unit, user.district) not in {scope, ("hq", "statewide")} or (
        assessment and (assessment.unit, assessment.district) != scope
    ):
        raise HTTPException(403, "Outside scope")
    domain = (urlsplit(ind.canonical_value).hostname or ind.canonical_value).lower()
    static_or_sub_wl = False
    if ind.indicator_type in ("url", "domain"):
        suffixes, wl_domains = await _load_effective_whitelist(session)
        static_or_sub_wl = is_domain_whitelisted(
            ind.canonical_value, suffixes=suffixes, domains=wl_domains
        )
    conflict = bool(
        ind.is_whitelisted
        or (assessment and assessment.whitelisted_conflict)
        or static_or_sub_wl
        or await session.scalar(
            select(WhitelistEntry.id).where(
                WhitelistEntry.domain == domain, WhitelistEntry.active.is_(True)
            )
        )
    )
    vid = await _verification(session, assessment) if assessment else None
    oid = None
    blockers = []
    if not assessment or not vid:
        blockers.append("verification")
    else:
        current = await session.scalar(
            select(Assessment.id)
            .where(Assessment.indicator_id == ind.id)
            .order_by(Assessment.created_at.desc(), Assessment.id.desc())
            .limit(1)
        )
        operation = (
            await session.execute(
                text("""SELECT state,assessment_id FROM workflow_operation
            WHERE indicator_id=:iid AND monitor_id IS NULL ORDER BY created_at DESC LIMIT 1"""),
                {"iid": ind.id},
            )
        ).first()
        if operation and (
            operation.state != "completed" or operation.assessment_id != assessment.id
        ):
            blockers.append("collection")
        if current != assessment.id:
            blockers.append("superseded")
        binding = await resolve_investigation_binding(session, indicator=ind, assessment=assessment)
        if binding.review_freshness != "current":
            blockers.append("stale")
        if conflict:
            oid = await session.scalar(
                text("""SELECT version FROM notice_decision
                WHERE assessment_id=:aid AND verification_id=:vid AND action_id IS NULL
                AND decided_at > clock_timestamp() - interval '24 hours'
                ORDER BY version DESC LIMIT 1"""),
                {"aid": assessment.id, "vid": vid},
            )
    if conflict and not oid:
        blockers.append("whitelist")
    return {
        "assessment_revision": assessment.id if assessment else None,
        "verified_by": assessment.verified_by if assessment and vid else None,
        "verification_id": vid,
        "is_whitelisted": conflict,
        "override_id": oid,
        "blockers": blockers,
    }


async def _snapshot(session: AsyncSession, action_id: UUID) -> dict[str, Any]:
    row = (
        (
            await session.execute(
                text("SELECT * FROM notice_snapshot WHERE action_id=:id"), {"id": action_id}
            )
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(409, "Recreate unversioned draft")
    return dict(row)


@router.get("/notices/pending")
async def pending_notices(
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    offset: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
) -> dict[str, object]:
    if not {"supervisor", "legal_reviewer"}.intersection(user.roles) or not await opa.check_allow(
        action="document:read", user=user, resource={"unit": user.unit, "district": user.district}
    ):
        raise HTTPException(403, "Approval inbox denied")
    snapshot = table(
        "notice_snapshot",
        column("action_id"),
        column("assessment_id"),
        column("verification_id"),
        column("version"),
    )
    latest_assessment = (
        select(Assessment.id)
        .where(Assessment.indicator_id == Indicator.id)
        .correlate(Indicator)
        .order_by(Assessment.created_at.desc(), Assessment.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    latest_verification = (
        select(Verification.id)
        .where(Verification.assessment_id == Assessment.id)
        .correlate(Assessment)
        .order_by(Verification.verified_at.desc(), Verification.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    scope_cond = (
        true()
        if (user.unit, user.district) == ("hq", "statewide")
        else and_(Action.unit == user.unit, Action.district == user.district)
    )
    base_filters = (
        Action.status == "draft",
        Action.unit == Assessment.unit,
        Action.district == Assessment.district,
        Indicator.unit == Assessment.unit,
        Indicator.district == Assessment.district,
        scope_cond,
        Assessment.verification_status == "confirmed",
        Assessment.id == latest_assessment,
        snapshot.c.verification_id == latest_verification,
    )
    total = await session.scalar(
        select(func.count())
        .select_from(Action)
        .join(Assessment, Assessment.id == Action.assessment_id)
        .join(Indicator, Indicator.id == Assessment.indicator_id)
        .join(
            snapshot,
            and_(snapshot.c.action_id == Action.id, snapshot.c.assessment_id == Assessment.id),
        )
        .where(*base_filters)
    )
    rows = await session.execute(
        select(
            Action.id.label("action_id"),
            Indicator.id.label("indicator_id"),
            snapshot.c.version,
        )
        .join(Assessment, Assessment.id == Action.assessment_id)
        .join(Indicator, Indicator.id == Assessment.indicator_id)
        .join(
            snapshot,
            and_(snapshot.c.action_id == Action.id, snapshot.c.assessment_id == Assessment.id),
        )
        .where(*base_filters)
        .order_by(Action.created_at.desc(), Action.id)
        .limit(limit)
        .offset(offset)
    )
    return {"count": total, "items": [dict(row) for row in rows.mappings()]}


@router.get("/notices/{action_id}")
async def saved_notice(
    action_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, Any]:
    action = await session.get(Action, action_id)
    if (
        not action
        or (user.unit, user.district) not in {(action.unit, action.district), ("hq", "statewide")}
        or not await opa.check_allow(
            action="document:read",
            user=user,
            resource={"unit": action.unit, "district": action.district},
        )
    ):
        raise HTTPException(403, "Read denied")
    snapshot = await _snapshot(session, action.id)
    assessment = await session.get(Assessment, action.assessment_id)
    if not assessment or (assessment.unit, assessment.district) != (action.unit, action.district):
        raise HTTPException(409, "Assessment unavailable")
    return {
        **snapshot,
        "generated_by_me": bool(
            await session.scalar(
                select(Document.id)
                .where(Document.action_id == action.id, Document.generated_by == user.user_id)
                .limit(1)
            )
        ),
        "indicator_id": assessment.indicator_id,
        "status": action.status,
        "approved_by": action.approved_by,
    }


@router.post("/actions/{indicator_id}/preflight")
async def preflight(
    indicator_id: UUID,
    payload: NoticeDraftRequest,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, Any]:
    ind = await _load_indicator_or_404(session, indicator_id)
    if not await opa.check_allow(
        action="action:draft", user=user, resource={"unit": ind.unit, "district": ind.district}
    ):
        raise HTTPException(403, "Draft denied")
    assessment = await session.scalar(
        select(Assessment)
        .where(Assessment.indicator_id == ind.id)
        .order_by(Assessment.created_at.desc(), Assessment.id.desc())
        .limit(1)
    )
    state = await _state(session, ind, assessment, user)
    templates_dir_env = os.environ.get("TRACE_TEMPLATES_DIR")
    try:
        ensure_default_templates(
            Path(templates_dir_env) if templates_dir_env else None,
            require_existing=True,
        )
    except FileNotFoundError:
        state["blockers"].append("template")
    context = {}
    if assessment and not state["blockers"]:
        try:
            context = await _resolve_notice(
                session,
                action=Action(id=uuid4()),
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
        except HTTPException as exc:
            if exc.status_code != 409:
                raise
            state["blockers"].append("evidence")
    fields = _fields(context)
    return {
        **state,
        "fields": fields,
        "ready": not state["blockers"] and all(f["ok"] for f in fields),
    }


@router.get("/operations/{job_id}")
async def operation_status(
    job_id: UUID,
    response: Response,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    row = (
        (
            await session.execute(
                text("""SELECT o.id AS job_id,o.indicator_id,o.state,o.attempts,
      o.created_at,o.error_code,o.assessment_id,i.unit,i.district,
      CASE WHEN o.state IN ('queued','signalling') AND o.attempts>0
        THEN o.next_attempt END AS retry_at
      FROM workflow_operation o JOIN indicator i ON i.id=o.indicator_id WHERE o.id=:id"""),
                {"id": job_id},
            )
        )
        .mappings()
        .first()
    )
    if not row or (user.unit, user.district) not in {(row.unit, row.district), ("hq", "statewide")}:
        raise HTTPException(404, "Job unavailable")
    if not await opa.check_allow(
        action="indicator:read", user=user, resource={"unit": row.unit, "district": row.district}
    ):
        raise HTTPException(403, "Status denied")
    events = await session.execute(
        text("""SELECT seq,stage,status,attempt,recorded_at,error_code
        FROM workflow_event WHERE operation_id=:id ORDER BY seq"""),
        {"id": job_id},
    )
    return {
        **row,
        "events": [dict(e) for e in events.mappings()],
        "terminal": row.state in ("completed", "failed", "blocked"),
    }
