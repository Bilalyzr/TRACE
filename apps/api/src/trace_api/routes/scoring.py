"""Risk Scoring explainability, YAML ruleset dry-run preview, publish, and calibration APIs."""

from __future__ import annotations

import hashlib
from dataclasses import asdict
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit import AuditService
from trace_api.auth import (
    OPAClient,
    get_current_user,
    get_opa_client,
    require_policy,
    require_recent_auth,
)
from trace_api.db.models import Assessment, ConfigVersion, Verification
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_domain import UserPrincipal
from trace_scoring import (
    default_ruleset_path,
    dry_run_ruleset,
    generate_calibration_report,
    load_ruleset,
    parse_ruleset_yaml,
)

router = APIRouter(prefix="/v1", tags=["scoring-rulesets"])


class RulesetDryRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml_content: str = Field(min_length=10)
    limit: int = Field(default=100, ge=1, le=1000)


class RulesetPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml_content: str = Field(min_length=10)


@router.get("/config/rulesets")
async def get_rulesets(
    _user: Annotated[UserPrincipal, Depends(require_policy("config:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    history = (
        (
            await session.execute(
                select(ConfigVersion)
                .where(ConfigVersion.config_type.in_(("ruleset", "rulesets")))
                .order_by(ConfigVersion.published_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    active_yaml = default_ruleset_path().read_text(encoding="utf-8")
    active = load_ruleset()
    packaged = {"version": active.version, "yaml_content": active_yaml}
    if history:
        cand_yaml = (history[0].payload or {}).get("yaml_content")
        if isinstance(cand_yaml, str) and cand_yaml.strip():
            try:
                active = parse_ruleset_yaml(cand_yaml)
                active_yaml = cand_yaml
            except Exception:
                import logging

                logging.getLogger(__name__).warning(
                    "Falling back to default ruleset YAML; latest ConfigVersion failed to parse"
                )
    return {
        "packaged_ruleset": packaged,
        "default_ruleset": {
            "ruleset": active.ruleset,
            "version": active.version,
            "rule_count": len(active.rules),
            "override_count": len(active.overrides),
            "yaml_content": active_yaml,
        },
        "published_versions": [
            {
                "version_tag": row.version_tag,
                "sha256": row.sha256,
                "published_by": row.published_by,
                "published_at": row.published_at.isoformat(),
                "payload": row.payload,
            }
            for row in history
        ],
    }


@router.post("/config/rulesets/dry-run")
async def dry_run_candidate_ruleset(
    payload: RulesetDryRunRequest,
    _user: Annotated[UserPrincipal, Depends(require_policy("config:write"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Preview score/level deltas over the last N stored assessments before publishing (SCR-6)."""
    try:
        candidate = parse_ruleset_yaml(payload.yaml_content)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid ruleset YAML: {exc}",
        ) from exc

    rows = (
        (
            await session.execute(
                select(Assessment).order_by(Assessment.created_at.desc()).limit(payload.limit)
            )
        )
        .scalars()
        .all()
    )
    baseline_records: list[dict[str, Any]] = []
    for a in rows:
        rat = dict(a.rationale or {})
        snap = rat.get("input_snapshot")
        if not isinstance(snap, dict):
            continue
        baseline_records.append(
            {
                "assessment_id": str(a.id),
                "input_snapshot": snap,
                "overall_percentage": float(a.risk_score),
                "level": rat.get("final_level"),
                "notice_blocked": bool(a.whitelisted_conflict),
            }
        )

    summary = dry_run_ruleset(candidate, baseline_records)
    return asdict(summary)


@router.post("/config/rulesets/publish", status_code=status.HTTP_201_CREATED)
async def publish_ruleset(
    payload: RulesetPublishRequest,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Validate and publish a new versioned scoring ruleset into config_version (SCR-5)."""
    if not await opa.check_allow(action="config:write", user=user, resource={}):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    try:
        parsed = parse_ruleset_yaml(payload.yaml_content)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid ruleset YAML: {exc}",
        ) from exc

    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext('config:rulesets'))"))
    if (
        len(parsed.version) > 64
        or parsed.version == load_ruleset().version
        or await session.scalar(
            select(ConfigVersion.id)
            .where(
                ConfigVersion.config_type.in_(("ruleset", "rulesets")),
                ConfigVersion.version_tag == parsed.version,
            )
            .limit(1)
        )
    ):
        raise HTTPException(409, "Use a new ruleset version of at most 64 characters")
    digest = hashlib.sha256(payload.yaml_content.encode("utf-8")).hexdigest()
    rec = ConfigVersion(
        id=uuid4(),
        config_type="ruleset",
        version_tag=parsed.version,
        sha256=digest,
        payload={"ruleset": parsed.ruleset, "yaml_content": payload.yaml_content},
        published_by=user.user_id,
    )
    session.add(rec)
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="config:ruleset_publish",
            object_ref=f"ruleset:{parsed.ruleset}@{parsed.version}",
            details={"sha256": digest, "rule_count": len(parsed.rules)},
            ruleset_version=parsed.version,
        )
    return {
        "ruleset": parsed.ruleset,
        "version": parsed.version,
        "sha256": digest,
        "rule_count": len(parsed.rules),
    }


@router.get("/assessments/calibration")
async def get_calibration_report(
    _user: Annotated[UserPrincipal, Depends(require_policy("config:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> dict[str, Any]:
    """Generate calibration report comparing score levels to human verdicts (SCR-7)."""
    rows = (
        (
            await session.execute(
                select(Assessment).order_by(Assessment.created_at.desc()).limit(limit)
            )
        )
        .scalars()
        .all()
    )
    ver_rows = (
        (
            await session.execute(
                select(Verification).order_by(Verification.verified_at.desc()).limit(limit)
            )
        )
        .scalars()
        .all()
    )
    latest_ver_by_assessment: dict[UUID, str] = {}
    for v in ver_rows:
        if v.assessment_id not in latest_ver_by_assessment:
            latest_ver_by_assessment[v.assessment_id] = v.decision

    records: list[dict[str, Any]] = []
    for a in rows:
        rat = dict(a.rationale or {})
        vstatus = latest_ver_by_assessment.get(a.id, a.verification_status)
        records.append(
            {
                "assessment_id": str(a.id),
                "ruleset_version": a.ruleset_version or "unknown",
                "level": rat.get("final_level") or "low",
                "verification_status": vstatus,
            }
        )
    return generate_calibration_report(records)


@router.get("/assessments/{assessment_id}/explain")
async def explain_assessment(
    assessment_id: UUID,
    user: Annotated[UserPrincipal, Depends(get_current_user)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Explain flags, weights, percentage breakdown, overrides, and ruleset version."""
    row = (
        await session.execute(select(Assessment).where(Assessment.id == assessment_id))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")

    allowed = await opa.check_allow(
        action="assessment:read",
        user=user,
        resource={"unit": row.unit, "district": row.district},
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    history = []
    if await opa.check_allow(
        action="assessment:verify",
        user=user,
        resource={"unit": row.unit, "district": row.district},
    ):
        reviews = await session.scalars(
            select(Verification)
            .where(Verification.assessment_id == assessment_id)
            .order_by(Verification.verified_at.desc(), Verification.id.desc())
        )
        for review in reviews:
            snapshot = review.review_snapshot
            history.append(
                {
                    "verification_id": str(review.id),
                    "capture_id": str(review.capture_id) if review.capture_id else None,
                    "decision": review.decision,
                    "reviewer": review.verifier_id,
                    "verified_at": review.verified_at.isoformat(),
                    "remarks": review.notes,
                    "snapshot": {k: v for k, v in snapshot.items() if k != "request_sha256"}
                    if snapshot
                    else None,
                }
            )
    rat = dict(row.rationale or {})
    capture_id = rat.get("capture_id")
    # Ensure every triggered flag carries a non-empty explanation/description and evidence citation.
    for group in ("payment", "overall"):
        value = rat.get(group)
        if isinstance(value, dict):
            norm_flags = []
            for flag in value.get("flags", []):
                if flag.get("triggered"):
                    expl = str(
                        flag.get("explanation")
                        or flag.get("description")
                        or flag.get("title")
                        or ""
                    ).strip()
                    norm_flags.append(
                        {
                            **flag,
                            "explanation": expl,
                            "description": expl,
                            "evidence_id": flag.get("evidence_id") or capture_id,
                        }
                    )
                else:
                    norm_flags.append(flag)
            rat[group] = {**value, "flags": norm_flags}

    raw_ov = rat.get("overall")
    overall_bd: dict[str, Any] = raw_ov if isinstance(raw_ov, dict) else {}
    overall_insufficient = bool(overall_bd.get("insufficient_evidence"))
    app_cnt = int(overall_bd.get("applicable_count", 0) or 0)
    trig_cnt = int(overall_bd.get("triggered_count", 0) or 0)
    if overall_insufficient or app_cnt <= 0:
        raw_red_flag_pct: float | None = None
    elif overall_bd.get("raw_percentage") is not None:
        raw_red_flag_pct = float(overall_bd["raw_percentage"])
    else:
        raw_red_flag_pct = round((trig_cnt / app_cnt) * 100.0, 2)

    return {
        "assessment_id": str(row.id),
        "review_history": history,
        "indicator_id": str(row.indicator_id),
        "fraud_category": row.fraud_category,
        "risk_score": row.risk_score,
        "raw_red_flag_percentage": raw_red_flag_pct,
        "verification_status": row.verification_status,
        "whitelisted_conflict": row.whitelisted_conflict,
        "ruleset_version": row.ruleset_version,
        "model_version": row.model_version,
        "prompt_template_hash": row.prompt_template_hash,
        "final_level": rat.get("final_level"),
        "status": rat.get("status"),
        "recommended_action": rat.get("recommended_action"),
        "notice_blocked": rat.get("notice_blocked", row.whitelisted_conflict),
        "overrides_applied": rat.get("overrides_applied", []),
        "payment": rat.get("payment"),
        "overall": rat.get("overall"),
        "classification": rat.get("classification"),
        "snapshot_sha256": rat.get("snapshot_sha256"),
    }
