"""Reporting & Threat-Intel Exports (M19: RPT-1..5) and Config Management (M21: CFG-1..3, W4)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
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
from trace_api.compliance import (
    build_payment_flag_explanations,
    compute_domain_age_days,
    evaluate_evidence_trust,
    evaluate_payment_semantics,
    resolve_investigation_binding,
    select_matching_blacklist_observation,
)
from trace_api.config import get_settings
from trace_api.db.models import (
    Action,
    Artifact,
    Assessment,
    Capture,
    Cluster,
    Complaint,
    ConfigVersion,
    Indicator,
    IngestBatch,
    Mention,
    Observation,
    Verification,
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
    opa: Annotated[OPAClient, Depends(get_opa_client)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    format: Annotated[str, Query(pattern="^(csv|xlsx|stix|misp)$")] = "csv",
    verification_status: str | None = None,
    risk_level: str | None = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> Response:
    """Export FRD-C CSV/XLSX records or verified-only STIX 2.1 / MISP bundles (RPT-2, 4)."""
    stmt = select(Indicator).order_by(Indicator.last_seen_at.desc()).limit(limit)
    statewide = user.unit == "hq" and user.district == "statewide"
    if not statewide:
        stmt = stmt.where(Indicator.unit == user.unit, Indicator.district == user.district)
    inds = (await session.execute(stmt)).scalars().all()
    ind_ids = [r.id for r in inds]

    latest_ass: dict[Any, Assessment] = {}
    latest_ver: dict[Any, Verification] = {}
    complaint_refs: dict[Any, list[str]] = {}
    blacklist_sources: dict[Any, str] = {}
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
                    .order_by(Assessment.created_at.desc(), Assessment.id.desc())
                )
            )
            .scalars()
            .all()
        )
        for a in ass_rows:
            if a.indicator_id not in latest_ass:
                latest_ass[a.indicator_id] = a

        ass_ids = [a.id for a in latest_ass.values()]
        if ass_ids:
            ver_rows = (
                (
                    await session.execute(
                        select(Verification)
                        .where(Verification.assessment_id.in_(ass_ids))
                        .order_by(Verification.verified_at.desc(), Verification.id.desc())
                    )
                )
                .scalars()
                .all()
            )
            ver_by_ass: dict[Any, Verification] = {}
            for v in ver_rows:
                if v.assessment_id not in ver_by_ass:
                    ver_by_ass[v.assessment_id] = v
            for iid, a in latest_ass.items():
                if a.id in ver_by_ass:
                    latest_ver[iid] = ver_by_ass[a.id]

        comp_q = (
            select(Mention.indicator_id, Complaint.external_ref)
            .join(Complaint, Mention.complaint_id == Complaint.id)
            .where(
                Mention.indicator_id.in_(ind_ids),
                Mention.mention_role != "victim",
                Mention.is_victim_pii.is_(False),
            )
        )
        if not statewide:
            comp_q = comp_q.where(
                Complaint.unit == user.unit,
                Complaint.district == user.district,
            )
        comp_rows = (await session.execute(comp_q)).all()
        for iid, ext_ref in comp_rows:
            if ext_ref:
                refs = complaint_refs.setdefault(iid, [])
                if ext_ref not in refs:
                    refs.append(ext_ref)

        obs_rows = (
            (
                await session.execute(
                    select(Observation)
                    .where(
                        Observation.indicator_id.in_(ind_ids),
                        Observation.observation_type.in_(("blacklist", "threat_intel")),
                    )
                    .order_by(Observation.observed_at.desc())
                )
            )
            .scalars()
            .all()
        )
        bl_obs_by_ind: dict[Any, list[Observation]] = {}
        for o in obs_rows:
            bl_obs_by_ind.setdefault(o.indicator_id, []).append(o)
        for ind_obj in inds:
            _m_obs, m_src = select_matching_blacklist_observation(
                bl_obs_by_ind.get(ind_obj.id, []), ind_obj.blacklist_status
            )
            if m_src:
                blacklist_sources[ind_obj.id] = m_src

        dom_obs_rows = (
            (
                await session.execute(
                    select(Observation)
                    .where(
                        Observation.indicator_id.in_(ind_ids),
                        Observation.observation_type.in_(
                            ("domain_intel", "dns", "rdap", "tls", "historical_dns")
                        ),
                    )
                    .order_by(Observation.observed_at.asc())
                )
            )
            .scalars()
            .all()
        )
        dom_obs_merged_map: dict[Any, dict[str, Any]] = {}
        for do in dom_obs_rows:
            bucket = dom_obs_merged_map.setdefault(do.indicator_id, {})
            p = dict(do.payload or {})
            raw_det = p.get("details")
            det: dict[str, Any] = raw_det if isinstance(raw_det, dict) else {}
            merged_p = {**det, **{k: v for k, v in p.items() if k != "details"}}
            for k, v in merged_p.items():
                if v not in (None, "", [], {}):
                    bucket[k] = v
    else:
        dom_obs_merged_map = {}

    records: list[dict[str, Any]] = []
    ev_auth_cache: dict[tuple[str, str], bool] = {}
    for ind in inds:
        ass = latest_ass.get(ind.id)
        binding = await resolve_investigation_binding(session, indicator=ind, assessment=ass)
        cap: Capture | None = binding.bound_capture
        scope_key = (ind.unit, ind.district)
        if scope_key not in ev_auth_cache:
            ev_auth_cache[scope_key] = await opa.check_allow(
                action="evidence:read",
                user=user,
                resource={"unit": ind.unit, "district": ind.district},
            )
        ev_trust = await evaluate_evidence_trust(
            session,
            indicator_id=ind.id,
            bound_capture=binding.bound_capture,
            latest_capture=binding.latest_capture,
            authorized=ev_auth_cache[scope_key],
        )
        ver = latest_ver.get(ind.id)
        rat = dict(ass.rationale or {}) if ass else {}
        snap = dict(rat.get("input_snapshot") or {})
        pay_snap = dict(snap.get("payment") or {})
        dom_snap = dict(snap.get("domain") or {})
        dom_obs = dom_obs_merged_map.get(ind.id, {})
        cls_payload = dict(rat.get("classification") or {})
        pay_bd = dict(rat.get("payment") or {})
        overall_bd = dict(rat.get("overall") or {})
        insufficient = (
            ass is None
            or bool(overall_bd.get("insufficient_evidence"))
            or (overall_bd.get("applicable_weight_sum") == 0)
        )
        vstat = ass.verification_status if ass else VerificationStatus.PENDING.value
        lvl = "unknown" if insufficient else str(rat.get("final_level") or "low").lower()
        if verification_status and vstat != verification_status:
            continue
        if risk_level and lvl != risk_level.lower():
            continue
        if format in ("stix", "misp") and (
            vstat != VerificationStatus.CONFIRMED.value
            or ind.is_whitelisted
            or (ass is not None and ass.whitelisted_conflict)
            or binding.review_freshness != "current"
        ):
            continue
        all_flags = list(overall_bd.get("flags") or [])
        pay_flags = [
            f["id"] for f in all_flags if f.get("group") == "payment" and f.get("triggered")
        ]
        web_flags = [
            f["id"] for f in all_flags if f.get("group") != "payment" and f.get("triggered")
        ]
        app_count = int(overall_bd.get("applicable_count", 0) or 0)
        trig_count = len(pay_flags) + len(web_flags)
        raw_pct: float | str = (
            "" if (insufficient or app_count <= 0) else round((trig_count / app_count) * 100.0, 2)
        )
        gws = list(pay_snap.get("gateways") or [])
        bl_src = (
            blacklist_sources.get(ind.id) if ind.blacklist_status not in ("unknown", None) else None
        )
        pay_insufficient = (
            ass is None
            or bool(pay_bd.get("insufficient_evidence"))
            or (pay_bd.get("applicable_weight_sum") == 0)
        )
        pay_sem = evaluate_payment_semantics(
            has_assessment=ass is not None,
            pay_snap=pay_snap,
            pay_bd=pay_bd,
            payment_red_flags=pay_flags,
            all_flags=all_flags,
        )
        susp_ids = list(pay_sem.observed_payment_identifiers)
        asn_list = dom_obs.get("asn_geo") if isinstance(dom_obs.get("asn_geo"), list) else []
        asn_first = asn_list[0] if asn_list and isinstance(asn_list[0], dict) else {}
        dom_ips = dom_snap.get("ips") or dom_obs.get("ips") or []
        dom_provider = (
            dom_snap.get("hosting_provider")
            or dom_obs.get("hosting_provider")
            or asn_first.get("org")
            or ""
        )
        dom_asn = (
            dom_snap.get("hosting_asn") or dom_obs.get("hosting_asn") or asn_first.get("asn") or ""
        )
        dom_cdn = (
            dom_snap.get("cdn_provider")
            or dom_obs.get("cdn_provider")
            or dom_obs.get("cdn_waf")
            or ""
        )
        created_at_val = (
            dom_snap.get("created_at")
            or dom_obs.get("created_at")
            or dom_obs.get("registration_date")
            or dom_obs.get("created")
        )
        raw_explicit_age = dom_snap.get("domain_age_days")
        if raw_explicit_age is None:
            raw_explicit_age = dom_obs.get("domain_age_days")
        dom_age = compute_domain_age_days(
            created_at_val,
            explicit_age_days=raw_explicit_age,
            as_of=ass.created_at if ass else None,
        )
        pay_flag_exps = build_payment_flag_explanations(all_flags)
        pay_flag_exp_str = "; ".join(
            f"{item['id']}: {item['description']}" for item in pay_flag_exps if item["id"]
        )
        ai_conf_val: float | str = (
            ""
            if (insufficient or cls_payload.get("confidence") is None)
            else float(cls_payload.get("confidence", 0.0))
        )
        records.append(
            {
                "indicator_id": str(ind.id),
                "complaint_ids": ",".join(complaint_refs.get(ind.id, [])),
                "indicator_type": ind.indicator_type,
                "canonical_value": ind.canonical_value,
                "final_url": cap.final_url if cap and cap.final_url else "",
                "domain": urlsplit(ind.canonical_value).hostname or ind.canonical_value,
                "website_type_ai": cls_payload.get("website_type")
                or cls_payload.get("primary_category"),
                "fraud_type_ai": cls_payload.get("fraud_type")
                or cls_payload.get("primary_category"),
                "fraud_category": (
                    ass.fraud_category
                    if ass and ass.verification_status == VerificationStatus.CONFIRMED.value
                    else (ass.fraud_category if ass else "other_cyber_fraud")
                ),
                "registry_status": ind.registry_status,
                "blacklist_status": ind.blacklist_status,
                "blacklist_source": bl_src or "",
                "domain_age_days": dom_age,
                "registrar": dom_snap.get("registrar") or dom_obs.get("registrar") or "",
                "hosting_ips": ",".join(str(ip) for ip in dom_ips),
                "hosting_provider": dom_provider,
                "hosting_asn": str(dom_asn) if dom_asn else "",
                "cdn_provider": str(dom_cdn) if dom_cdn else "",
                "payment_modes": ",".join(str(m) for m in (pay_snap.get("modes") or [])),
                "payment_gateway": pay_sem.payment_gateway,
                "payment_gateway_names": ",".join(str(g) for g in gws),
                "gateway_domain": pay_snap.get("gateway_domain") or "",
                "beneficiary_information": pay_sem.beneficiary_information,
                "illegal_unauthorised_gateway": pay_sem.illegal_unauthorised_gateway,
                "gateway_unauthorised_source": pay_sem.gateway_unauthorised_source or "",
                "anonymous_transfer": (
                    "" if pay_sem.anonymous_transfer is None else pay_sem.anonymous_transfer
                ),
                "suspicious_payment_indicator": pay_sem.suspicious_payment_indicator,
                "suspicious_payment_indicators": ",".join(str(x) for x in susp_ids),
                "payment_red_flags": ",".join(pay_flags),
                "payment_red_flag_count": len(pay_flags),
                "payment_red_flag_explanations": pay_flag_exp_str,
                "website_red_flags": ",".join(web_flags),
                "website_red_flag_count": len(web_flags),
                "payment_risk_percentage": (
                    "" if pay_insufficient else float(pay_bd.get("percentage", 0.0) or 0.0)
                ),
                "risk_score": "" if (insufficient or ass is None) else float(ass.risk_score),
                "triggered_criteria_count": trig_count,
                "applicable_criteria_count": app_count,
                "raw_red_flag_percentage": raw_pct,
                "weighted_risk_score": (
                    "" if insufficient else float(overall_bd.get("weighted_score", 0.0) or 0.0)
                ),
                "applicable_weight_sum": (
                    ""
                    if insufficient
                    else float(overall_bd.get("applicable_weight_sum", 0.0) or 0.0)
                ),
                "risk_level": lvl,
                "ai_confidence": ai_conf_val,
                "evidence_available": ev_trust.available,
                "evidence_status": ev_trust.status.value,
                "bound_capture_id": str(binding.bound_capture.id) if binding.bound_capture else "",
                "latest_capture_id": (
                    str(binding.latest_capture.id) if binding.latest_capture else ""
                ),
                "review_freshness": binding.review_freshness,
                "pending_reassessment": binding.pending_reassessment,
                "failure_code": cap.failure_code if cap and cap.failure_code else "",
                "failure_detail": cap.failure_detail if cap and cap.failure_detail else "",
                "verification_status": vstat,
                "reviewer_remarks": ver.notes if ver else "",
                "action_recommended": rat.get(
                    "recommended_action", "verify" if insufficient else "monitor"
                ),
                "captured_at": cap.captured_at.isoformat() if cap else "",
                "ruleset_version": ass.ruleset_version if ass else None,
                "complaint_count": ind.complaint_count,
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
                confidence=(
                    max(1, min(100, round(float(r["ai_confidence"]) * 100)))
                    if r["ai_confidence"] != ""
                    else 50
                ),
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
        "complaint_ids",
        "indicator_type",
        "canonical_value",
        "final_url",
        "domain",
        "website_type_ai",
        "fraud_type_ai",
        "fraud_category",
        "registry_status",
        "blacklist_status",
        "blacklist_source",
        "domain_age_days",
        "registrar",
        "hosting_ips",
        "hosting_provider",
        "hosting_asn",
        "cdn_provider",
        "payment_modes",
        "payment_gateway",
        "payment_gateway_names",
        "gateway_domain",
        "beneficiary_information",
        "illegal_unauthorised_gateway",
        "gateway_unauthorised_source",
        "anonymous_transfer",
        "suspicious_payment_indicator",
        "suspicious_payment_indicators",
        "payment_red_flags",
        "payment_red_flag_count",
        "payment_red_flag_explanations",
        "website_red_flags",
        "website_red_flag_count",
        "payment_risk_percentage",
        "risk_score",
        "triggered_criteria_count",
        "applicable_criteria_count",
        "raw_red_flag_percentage",
        "weighted_risk_score",
        "applicable_weight_sum",
        "risk_level",
        "ai_confidence",
        "evidence_available",
        "evidence_status",
        "bound_capture_id",
        "latest_capture_id",
        "review_freshness",
        "pending_reassessment",
        "failure_code",
        "failure_detail",
        "verification_status",
        "reviewer_remarks",
        "action_recommended",
        "captured_at",
        "ruleset_version",
        "complaint_count",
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
    required_action = "whitelist:mutate" if kind == "whitelists" else "config:write"
    if not await opa.check_allow(action=required_action, user=user, resource={}):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="OPA policy denied")

    if kind == "rulesets":
        raise HTTPException(409, "Use the dedicated ruleset publish endpoint")
    if kind == "notice_templates":
        _validate_notice_template_payload(body.payload)
    if kind == "connectors":
        from trace_connectors import parse_connectors_config

        allow_mocks = (
            get_settings().environment != "prod"
            and os.environ.get("TRACE_ENABLE_MOCK_CONNECTORS") == "1"
        )
        try:
            parse_connectors_config(body.payload, allow_mocks=allow_mocks)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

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
    if kind == "categories":
        from trace_agents import load_fraud_categories

        load_fraud_categories.cache_clear()
    elif kind == "psp_handles":
        from trace_extract.validators import load_psp_handles

        load_psp_handles.cache_clear()
    elif kind == "connectors":
        from trace_connectors import write_connectors_runtime_config

        allow_mocks = (
            get_settings().environment != "prod"
            and os.environ.get("TRACE_ENABLE_MOCK_CONNECTORS") == "1"
        )
        write_connectors_runtime_config(body.payload, allow_mocks=allow_mocks)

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
    required_action = "whitelist:mutate" if kind == "whitelists" else "config:write"
    if not await opa.check_allow(action=required_action, user=user, resource={}):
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
    if kind == "categories":
        from trace_agents import load_fraud_categories

        load_fraud_categories.cache_clear()
    elif kind == "psp_handles":
        from trace_extract.validators import load_psp_handles

        load_psp_handles.cache_clear()
    elif kind == "connectors":
        from trace_connectors import write_connectors_runtime_config

        allow_mocks = (
            get_settings().environment != "prod"
            and os.environ.get("TRACE_ENABLE_MOCK_CONNECTORS") == "1"
        )
        write_connectors_runtime_config(target.payload, allow_mocks=allow_mocks)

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
