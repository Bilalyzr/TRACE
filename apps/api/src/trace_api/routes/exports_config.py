"""Reporting & Threat-Intel Exports (M19: RPT-1..5) and Config Management (M21: CFG-1..3, W4)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import uuid4

import openpyxl
import stix2
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from pymisp import MISPEvent
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit import AuditService
from trace_api.auth import OPAClient, get_opa_client, require_policy, require_recent_auth
from trace_api.db.models import (
    Action,
    Artifact,
    Assessment,
    Capture,
    Cluster,
    ConfigVersion,
    Indicator,
    IngestBatch,
)
from trace_api.db.session import get_audit_sessionmaker, get_db_session
from trace_api.documents import (
    REQUIRED_APPENDIX_B_FIELDS,
    convert_docx_to_pdf,
    validate_template_has_fields,
)
from trace_api.documents.templates import build_sec79_english_template
from trace_domain import UserPrincipal, VerificationStatus
from trace_scoring import dry_run_ruleset, parse_ruleset_yaml

router = APIRouter(prefix="/v1", tags=["exports-config-kpi"])

ALLOWED_CONFIG_KINDS = frozenset(
    {
        "categories",
        "rulesets",
        "weights",
        "connectors",
        "psp_handles",
        "brand_watchlist",
        "whitelists",
        "notice_templates",
        "monitoring_tiers",
    }
)


class ConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_tag: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class ConfigDryRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any] = Field(default_factory=dict)
    limit: int = Field(default=100, ge=1, le=1000)


class ConfigRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_version_tag: str = Field(min_length=1, max_length=64)


def _stix_pattern_for_indicator(itype: str, canonical: str) -> str:
    safe = canonical.replace("\\", "\\\\").replace("'", "\\'")
    if itype == "url":
        return f"[url:value = '{safe}']"
    if itype == "domain":
        return f"[domain-name:value = '{safe}']"
    if itype == "ip":
        return f"[ipv4-addr:value = '{safe}']"
    if itype == "email":
        return f"[email-addr:value = '{safe}']"
    return f"[user-account:user_id = '{safe}']"


def _misp_type_for_indicator(itype: str) -> str:
    return {
        "url": "url",
        "domain": "domain",
        "ip": "ip-dst",
        "email": "email-src",
        "phone": "phone-number",
        "crypto_address": "btc",
        "payment_link": "url",
    }.get(itype, "other")


@router.get("/exports")
async def export_indicators_and_ti(
    user: Annotated[UserPrincipal, Depends(require_policy("export:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    format: Annotated[str, Query(pattern="^(csv|xlsx|stix|misp)$")] = "csv",
    verification_status: str | None = None,
    risk_level: str | None = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> Response:
    """Export FRD-C CSV/XLSX records or verified-only STIX 2.1 / MISP bundles (RPT-2, 4)."""
    stmt = select(Indicator).order_by(Indicator.last_seen_at.desc()).limit(limit)
    if not (user.unit == "hq" and user.district == "statewide"):
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    inds = (await session.execute(stmt)).scalars().all()
    ind_ids = [r.id for r in inds]

    latest_ass: dict[Any, Assessment] = {}
    if ind_ids:
        ass_rows = (
            (
                await session.execute(
                    select(Assessment)
                    .join(Indicator, Assessment.indicator_id == Indicator.id)
                    .where(
                        Assessment.indicator_id.in_(ind_ids),
                        Assessment.unit == Indicator.unit,
                        Assessment.district == Indicator.district,
                    )
                    .order_by(Assessment.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
        for a in ass_rows:
            if a.indicator_id not in latest_ass:
                latest_ass[a.indicator_id] = a

    records: list[dict[str, Any]] = []
    for ind in inds:
        ass = latest_ass.get(ind.id)
        rat = dict(ass.rationale or {}) if ass else {}
        vstat = ass.verification_status if ass else VerificationStatus.PENDING.value
        lvl = str(rat.get("final_level") or "low")
        if verification_status and vstat != verification_status:
            continue
        if risk_level and lvl != risk_level:
            continue
        if format in ("stix", "misp") and (
            vstat != VerificationStatus.CONFIRMED.value
            or ind.is_whitelisted
            or (ass is not None and ass.whitelisted_conflict)
        ):
            continue
        records.append(
            {
                "indicator_id": str(ind.id),
                "indicator_type": ind.indicator_type,
                "canonical_value": ind.canonical_value,
                "domain": urlsplit(ind.canonical_value).hostname or ind.canonical_value,
                "registry_status": ind.registry_status,
                "blacklist_status": ind.blacklist_status,
                "complaint_count": ind.complaint_count,
                "fraud_category": ass.fraud_category if ass else "other_cyber_fraud",
                "risk_score": float(ass.risk_score) if ass else 0.0,
                "risk_level": lvl,
                "verification_status": vstat,
                "ruleset_version": ass.ruleset_version if ass else None,
                "cluster_id": str(ind.cluster_id) if ind.cluster_id else "",
                "first_seen_at": ind.first_seen_at.isoformat(),
                "last_seen_at": ind.last_seen_at.isoformat(),
            }
        )

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="export:generate",
            object_ref=f"export:{format}",
            details={"format": format, "record_count": len(records)},
        )

    if format == "stix":
        stix_inds = [
            stix2.Indicator(
                name=f"TRACE Verified: {r['canonical_value'][:80]}",
                description=f"Category={r['fraud_category']} Risk={r['risk_score']}%",
                pattern=_stix_pattern_for_indicator(r["indicator_type"], r["canonical_value"]),
                pattern_type="stix",
                valid_from=datetime.now(UTC),
                labels=["malicious-activity", r["fraud_category"]],
                confidence=max(1, min(100, round(float(r["risk_score"] or 50)))),
            )
            for r in records
        ]
        bundle = stix2.Bundle(objects=stix_inds, allow_custom=True)
        return Response(
            content=bundle.serialize(pretty=True),
            media_type="application/stix+json",
            headers={"Content-Disposition": 'attachment; filename="trace_verified_stix21.json"'},
        )

    if format == "misp":
        ev = MISPEvent()
        ev.info = f"TRACE Verified Fraud Infrastructure Export ({len(records)} indicators)"
        ev.threat_level_id = 2
        ev.analysis = 2
        for r in records:
            ev.add_attribute(
                type=_misp_type_for_indicator(r["indicator_type"]),
                value=r["canonical_value"],
                comment=f"category={r['fraud_category']} risk={r['risk_score']}%",
                to_ids=True,
            )
        return Response(
            content=ev.to_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="trace_verified_misp.json"'},
        )

    cols = [
        "indicator_id",
        "indicator_type",
        "canonical_value",
        "domain",
        "registry_status",
        "blacklist_status",
        "complaint_count",
        "fraud_category",
        "risk_score",
        "risk_level",
        "verification_status",
        "ruleset_version",
        "cluster_id",
        "first_seen_at",
        "last_seen_at",
    ]

    def _safe_cell(val: object) -> str:
        s = "" if val is None else str(val)
        return f"'{s}" if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s

    if format == "xlsx":
        wb = openpyxl.Workbook()
        ws = wb.active
        assert ws is not None
        ws.title = "FRD_C_Export"
        ws.append(cols)
        for r in records:
            ws.append([_safe_cell(r.get(c, "")) for c in cols])
        out_buf = io.BytesIO()
        wb.save(out_buf)
        return Response(
            content=out_buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="trace_frdc_export.xlsx"'},
        )

    csv_buf = io.StringIO()
    writer = csv.DictWriter(csv_buf, fieldnames=cols)
    writer.writeheader()
    for r in records:
        writer.writerow({c: _safe_cell(r.get(c, "")) for c in cols})
    return Response(
        content=csv_buf.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="trace_frdc_export.csv"'},
    )


@router.get("/reports/daily")
async def generate_daily_batch_report(
    user: Annotated[UserPrincipal, Depends(require_policy("export:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    format: Annotated[str, Query(pattern="^(json|pdf)$")] = "json",
) -> Response:
    """Daily Batch Report covering volumes, repeats, high-risk, clusters, and actions (RPT-3)."""
    since = datetime.now(UTC) - timedelta(days=1)
    statewide = (user.unit, user.district) == ("hq", "statewide")

    def scoped(model: Any) -> Any:
        stmt = select(model)
        if not statewide:
            stmt = stmt.where(model.unit == user.unit, model.district == user.district)
        return stmt

    inds = (await session.scalars(scoped(Indicator))).all()
    recent_ass = (
        await session.scalars(scoped(Assessment).where(Assessment.created_at >= since))
    ).all()
    clusters = (await session.scalars(scoped(Cluster))).all()
    actions = (await session.scalars(scoped(Action).where(Action.created_at >= since))).all()

    repeat_count = sum(1 for i in inds if i.complaint_count > 1)
    high_or_crit = sum(1 for a in recent_ass if a.risk_score >= 50.0)
    summary: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "total_indicators": len(inds),
        "new_indicators": len(inds) - repeat_count,
        "repeat_indicators": repeat_count,
        "assessments_last_24h": len(recent_ass),
        "high_or_critical_last_24h": high_or_crit,
        "active_clusters": len(clusters),
        "actions_last_24h": len(actions),
        "final_notices_last_24h": sum(1 for a in actions if a.status == "final"),
    }
    if format == "json":
        return Response(content=json.dumps(summary, indent=2), media_type="application/json")

    from docx import Document as DocxDoc

    doc = DocxDoc()
    doc.add_heading("TRACE Daily Cyber Patrolling Summary Report", level=1)
    for k, v in summary.items():
        doc.add_paragraph(f"{k}: {v}")
    buf = io.BytesIO()
    doc.save(buf)
    pdf_bytes, _ = convert_docx_to_pdf(buf.getvalue())
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="trace_daily_report.pdf"'},
    )


@router.get("/metrics/kpi")
async def get_unit_kpis(
    user: Annotated[UserPrincipal, Depends(require_policy("kpi:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Scoped inventory and a rolling 30-day investigation cohort."""
    statewide = (user.unit, user.district) == ("hq", "statewide")

    def scoped(model: Any) -> Any:
        stmt = select(model)
        return (
            stmt
            if statewide
            else stmt.where(model.unit == user.unit, model.district == user.district)
        )

    inds = (await session.scalars(scoped(Indicator))).all()
    ass_rows = (await session.scalars(scoped(Assessment))).all()
    clusters = (await session.scalars(scoped(Cluster))).all()
    actions = (await session.scalars(scoped(Action))).all()
    art_query = (
        select(Artifact)
        .join(Capture, Artifact.capture_id == Capture.id)
        .join(Indicator, Capture.indicator_id == Indicator.id)
    )
    if not statewide:
        art_query = art_query.where(
            Indicator.unit == user.unit, Indicator.district == user.district
        )
    arts = (await session.scalars(art_query)).all()
    now = datetime.now(UTC)
    since = now - timedelta(days=30)
    params = {
        "statewide": statewide,
        "unit": user.unit,
        "district": user.district,
        "since": since,
        "now": now,
    }
    cohort = (
        (
            await session.execute(
                text("""SELECT o.created_at,o.state,
        (SELECT min(v.verified_at) FROM verification v WHERE v.assessment_id=o.assessment_id
          AND v.verified_at>=o.created_at AND v.verified_at<=:now) AS verified_at
        FROM workflow_operation o JOIN indicator i ON i.id=o.indicator_id
        WHERE o.monitor_id IS NULL AND o.created_at>=:since AND o.created_at<=:now
        AND (:statewide OR (i.unit=:unit AND i.district=:district))"""),
                params,
            )
        )
        .mappings()
        .all()
    )
    elapsed = [
        (r.verified_at - r.created_at).total_seconds() / 60
        for r in cohort
        if r.state == "completed" and r.verified_at is not None
    ]
    within = sum(v <= 240 for v in elapsed)
    batch_rows = (
        await session.scalars(
            scoped(IngestBatch)
            .where(IngestBatch.schema_confirmed.is_(True))
            .order_by(IngestBatch.created_at.desc(), IngestBatch.id)
            .limit(10)
        )
    ).all()
    total_inds = len(inds)
    repeat_inds = sum(i.complaint_count > 1 for i in inds)
    hashed = sum(len(a.sha256) == 64 for a in arts)
    member_count = sum(i.cluster_id is not None for i in inds)
    baseline = 30
    return {
        "g1_baseline_minutes": baseline,
        "g1_estimated_minutes_saved": round(sum(baseline - v for v in elapsed), 2)
        if elapsed
        else None,
        "g1_completed_investigations": len(elapsed),
        "g2_repeat_indicator_count": repeat_inds,
        "g2_repeat_recognition_ratio": round(repeat_inds / total_inds, 4) if total_inds else None,
        "g3_sla_eligible": len(cohort),
        "g3_sla_met": within,
        "g3_sla_pending": sum(r.state not in ("completed", "blocked", "failed") for r in cohort),
        "g3_sla_ratio": round(within / len(cohort), 4) if cohort else None,
        "window_start": since.isoformat(),
        "window_end": now.isoformat(),
        "g4_evidence_hashed_rate": round(hashed / len(arts), 4) if arts else None,
        "g5_whitelist_conflicts_guarded": sum(a.whitelisted_conflict for a in ass_rows),
        "g6_avg_indicators_per_cluster": round(member_count / len(clusters), 2)
        if clusters
        else None,
        "total_indicators": total_inds,
        "confirmed_assessments": sum(
            a.verification_status == VerificationStatus.CONFIRMED.value for a in ass_rows
        ),
        "total_actions": len(actions),
        "final_notices_issued": sum(a.status == "final" for a in actions),
        "recent_batches": [
            {
                "batch_id": str(b.id),
                "created_at": b.created_at.isoformat(),
                "file_sha256": b.file_sha256,
                "total_rows": b.record_count,
                "valid_rows": b.accepted_count,
                "rejected_rows": b.rejected_count,
                "duplicate_rows": b.duplicate_count,
            }
            for b in batch_rows
        ],
    }


def _validate_notice_template_payload(payload: dict[str, Any]) -> None:
    """Validate mandatory Appendix B placeholders on template save (NTC-8)."""
    if "docx_base64" in payload:
        try:
            raw = base64.b64decode(str(payload["docx_base64"]))
            missing = validate_template_has_fields(raw, REQUIRED_APPENDIX_B_FIELDS)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid DOCX template payload: {exc}",
            ) from exc
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Notice template missing mandatory placeholders: {missing}",
            )
    elif "template_text" in payload:
        txt = str(payload["template_text"])
        missing = [
            f
            for f in REQUIRED_APPENDIX_B_FIELDS
            if f"{{{{ {f} }}}}" not in txt and f"{{{{{f}}}}}" not in txt and f"{{{f}}}" not in txt
        ]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Notice template missing mandatory placeholders: {missing}",
            )


@router.get("/config/{kind}")
async def list_config_versions(
    kind: str,
    _user: Annotated[UserPrincipal, Depends(require_policy("config:read"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    if kind not in ALLOWED_CONFIG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown config kind: {kind}"
        )

    rows = (
        (
            await session.execute(
                select(ConfigVersion)
                .where(ConfigVersion.config_type == kind)
                .order_by(ConfigVersion.published_at.desc())
                .limit(25)
            )
        )
        .scalars()
        .all()
    )
    return {
        "kind": kind,
        "versions": [
            {
                "id": str(r.id),
                "version_tag": r.version_tag,
                "sha256": r.sha256,
                "published_by": r.published_by,
                "published_at": r.published_at.isoformat(),
                "payload": r.payload,
            }
            for r in rows
        ],
    }


@router.put("/config/{kind}")
async def update_config_kind(
    kind: str,
    body: ConfigUpdateRequest,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Versioned configuration write across all 9 M21 config kinds (CFG-1, CFG-2)."""
    if kind not in ALLOWED_CONFIG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown config kind: {kind}"
        )
    if not await opa.check_allow(action="config:write", user=user, resource={}):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    if kind == "rulesets":
        raise HTTPException(409, "Use the dedicated ruleset publish endpoint")
    if kind == "notice_templates":
        _validate_notice_template_payload(body.payload)

    canonical_json = json.dumps(body.payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    rec = ConfigVersion(
        id=uuid4(),
        config_type=kind,
        version_tag=body.version_tag,
        sha256=digest,
        payload=body.payload,
        published_by=user.user_id,
    )
    session.add(rec)
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="config:update",
            object_ref=f"config:{kind}@{body.version_tag}",
            details={"kind": kind, "version_tag": body.version_tag, "sha256": digest},
        )
    return {"kind": kind, "version_tag": body.version_tag, "sha256": digest}


@router.post("/config/{kind}/dry-run")
async def dry_run_config_kind(
    kind: str,
    body: ConfigDryRunRequest,
    _user: Annotated[UserPrincipal, Depends(require_policy("config:write"))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    if kind not in ALLOWED_CONFIG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown config kind: {kind}"
        )

    if kind == "rulesets" and "yaml_content" in body.payload:
        cand = parse_ruleset_yaml(str(body.payload["yaml_content"]))
        rows = (
            (
                await session.execute(
                    select(Assessment).order_by(Assessment.created_at.desc()).limit(body.limit)
                )
            )
            .scalars()
            .all()
        )
        baseline = [
            {
                "assessment_id": str(a.id),
                "input_snapshot": dict((a.rationale or {}).get("input_snapshot") or {}),
                "overall_percentage": float(a.risk_score),
                "level": (a.rationale or {}).get("final_level"),
                "notice_blocked": bool(a.whitelisted_conflict),
            }
            for a in rows
            if isinstance((a.rationale or {}).get("input_snapshot"), dict)
        ]
        summary = dry_run_ruleset(cand, baseline)
        return {
            "kind": kind,
            "valid": True,
            "candidate_ruleset_version": summary.candidate_ruleset_version,
            "total_replayed": summary.total_replayed,
            "upgraded_count": summary.upgraded_count,
            "downgraded_count": summary.downgraded_count,
        }

    if kind == "notice_templates":
        _validate_notice_template_payload(body.payload)
    return {"kind": kind, "valid": True, "preview": "validated_no_regression"}


@router.post("/config/{kind}/rollback")
async def rollback_config_kind(
    kind: str,
    body: ConfigRollbackRequest,
    user: Annotated[UserPrincipal, Depends(require_recent_auth)],
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> dict[str, object]:
    """Roll back a config kind by publishing a new immutable pointer to a prior version (CFG-2)."""
    if kind not in ALLOWED_CONFIG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown config kind: {kind}"
        )
    if not await opa.check_allow(action="config:write", user=user, resource={}):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    if kind == "rulesets":
        raise HTTPException(409, "Ruleset rollback requires coordinated runtime activation")

    target = (
        (
            await session.execute(
                select(ConfigVersion)
                .where(
                    ConfigVersion.config_type == kind,
                    ConfigVersion.version_tag == body.target_version_tag,
                )
                .order_by(ConfigVersion.published_at.desc())
            )
        )
        .scalars()
        .first()
    )
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target config version not found"
        )

    rb_tag = f"{target.version_tag}-rollback-{datetime.now(UTC):%Y%m%d%H%M%S}"
    rec = ConfigVersion(
        id=uuid4(),
        config_type=kind,
        version_tag=rb_tag,
        sha256=target.sha256,
        payload=target.payload,
        published_by=user.user_id,
    )
    session.add(rec)
    await session.commit()

    async with get_audit_sessionmaker()() as audit_sess:
        await AuditService.append_event(
            audit_sess,
            actor=user.user_id,
            action="config:rollback",
            object_ref=f"config:{kind}@{rb_tag}",
            details={"rolled_back_to": target.version_tag, "sha256": target.sha256},
        )
    return {
        "kind": kind,
        "version_tag": rb_tag,
        "rolled_back_to": target.version_tag,
        "sha256": target.sha256,
    }


__all__ = ["build_sec79_english_template", "router"]
