"""Shared Phase 11 compliance evaluators for payment semantics, evidence trust, and freshness."""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.db.models import (
    Alert,
    Artifact,
    Assessment,
    Capture,
    Indicator,
    Observation,
    Verification,
)

log = logging.getLogger(__name__)


def format_utc_z(dt: datetime | None) -> str | None:
    """Normalize timestamps to canonical UTC ISO-8601 Z format (YYYY-MM-DDTHH:MM:SSZ)."""
    if dt is None:
        return None
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _effective_reference_dt(as_of: datetime | None = None) -> datetime:
    if as_of is not None:
        return as_of if as_of.tzinfo is not None else as_of.replace(tzinfo=UTC)
    frozen = os.environ.get("TRACE_FROZEN_CLOCK_UTC", "").strip()
    if frozen:
        try:
            dt = datetime.fromisoformat(frozen.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def compute_domain_age_days(
    created_at: object,
    *,
    explicit_age_days: object = None,
    as_of: datetime | None = None,
) -> int | None:
    """Compute unified domain age in days (C09) across detail API and exports."""
    if isinstance(created_at, datetime):
        c_dt = created_at if created_at.tzinfo is not None else created_at.replace(tzinfo=UTC)
        return max(0, (_effective_reference_dt(as_of) - c_dt).days)
    if isinstance(created_at, str) and created_at.strip():
        raw = created_at.strip()
        try:
            c_dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if c_dt.tzinfo is None:
                c_dt = c_dt.replace(tzinfo=UTC)
            return max(0, (_effective_reference_dt(as_of) - c_dt).days)
        except ValueError:
            try:
                c_date = date.fromisoformat(raw[:10])
                return max(0, (_effective_reference_dt(as_of).date() - c_date).days)
            except ValueError:
                pass
    if isinstance(explicit_age_days, (int, float)) and not isinstance(explicit_age_days, bool):
        return max(0, int(explicit_age_days))
    return None


def _obs_blacklist_state_and_source(obs: Observation) -> tuple[str | None, str | None]:
    payload = dict(obs.payload or {})
    raw_details = payload.get("details")
    details: dict[str, Any] = raw_details if isinstance(raw_details, dict) else {}
    raw_state = payload.get("blacklist_state") or details.get("blacklist_state")
    state = str(raw_state).strip().lower() if raw_state else None
    raw_source = payload.get("source") or details.get("source") or obs.source
    source = str(raw_source).strip() if raw_source else None
    return state, source


def select_matching_blacklist_observation(
    observations: Sequence[Observation],
    blacklist_status: str | None,
) -> tuple[Observation | None, str | None]:
    """Ensure C08 Blacklist Source originates from the exact observation backing C07."""
    if not blacklist_status or blacklist_status.strip().lower() == "unknown":
        return None, None
    target = blacklist_status.strip().lower()
    candidates = [
        o
        for o in observations
        if o.observation_type in ("blacklist", "threat_intel")
        and o.source != "ti:mock_domain_intel"
    ]
    if not candidates:
        return None, None
    # 1. Exact blacklist_state match (preferred — guarantees C07 & C08 share one observation)
    for obs in candidates:
        state, source = _obs_blacklist_state_and_source(obs)
        if state == target and source:
            return obs, source
    # 2. Legacy observations without explicit blacklist_state
    for obs in candidates:
        payload = dict(obs.payload or {})
        state, source = _obs_blacklist_state_and_source(obs)
        if state is None and source:
            matched = payload.get("matched")
            if target == "not_found" and matched is False:
                return obs, source
            if target in ("confirmed_blacklisted", "reported", "suspected") and matched is True:
                return obs, source
    return None, None


def build_payment_flag_explanations(
    all_flags: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return triggered payment red flags with AI/rule explanations & evidence citations."""
    out: list[dict[str, Any]] = []
    for f in all_flags:
        if f.get("group") == "payment" and f.get("triggered"):
            out.append(
                {
                    "id": str(f.get("id", "")),
                    "description": str(f.get("description") or f.get("explanation") or ""),
                    "weight": f.get("weight"),
                    "evidence_id": f.get("evidence_id"),
                }
            )
    return out


class EvidenceStatus(StrEnum):
    """Seven explicit evidence availability/trust states (D-F02)."""

    AVAILABLE_VERIFIED = "available_verified"
    PENDING_VERIFICATION = "pending_verification"
    QUARANTINED = "quarantined"
    MISSING = "missing"
    FAILED_INTEGRITY = "failed_integrity"
    EARLIER_CAPTURE_ONLY = "earlier_capture_only"
    UNAUTHORIZED = "unauthorized"


EVIDENCE_STATUS_LABELS: dict[EvidenceStatus, str] = {
    EvidenceStatus.AVAILABLE_VERIFIED: "Available & Verified",
    EvidenceStatus.PENDING_VERIFICATION: "Pending Verification",
    EvidenceStatus.QUARANTINED: "Quarantined",
    EvidenceStatus.MISSING: "Missing",
    EvidenceStatus.FAILED_INTEGRITY: "Failed Integrity Verification",
    EvidenceStatus.EARLIER_CAPTURE_ONLY: "Earlier-Capture Only",
    EvidenceStatus.UNAUTHORIZED: "Unauthorized Role",
}


@dataclass(frozen=True)
class PaymentSemantics:
    """Consistent tri-state payment & gateway semantics shared by API, exports, and UI."""

    payment_gateway: str
    illegal_unauthorised_gateway: str
    gateway_unauthorised_source: str | None
    beneficiary_information: str
    anonymous_transfer: bool | None
    suspicious_payment_indicator: str
    observed_payment_identifiers: tuple[str, ...]


def evaluate_payment_semantics(
    *,
    has_assessment: bool,
    pay_snap: dict[str, Any],
    pay_bd: dict[str, Any],
    payment_red_flags: list[str],
    all_flags: list[dict[str, Any]],
) -> PaymentSemantics:
    """Compute payment & gateway statuses strictly separating identifiers from risk flags."""
    modes = list(pay_snap.get("modes") or [])
    gateways = list(pay_snap.get("gateways") or [])
    observed_ids = (
        list(pay_snap.get("vpas") or [])
        + list(pay_snap.get("crypto_addresses") or [])
        + list(pay_snap.get("bank_accounts") or [])
        + list(pay_snap.get("payment_links") or [])
    )
    gw_identified = bool(gateways or pay_snap.get("gateway_identified"))
    gw_unidentified = bool(pay_snap.get("gateway_unidentified"))
    gw_activity_seen = bool(
        pay_snap.get("gateway_activity_seen") or gw_identified or gw_unidentified
    )
    pay_insufficient = (
        not has_assessment
        or bool(pay_bd.get("insufficient_evidence"))
        or (pay_bd.get("applicable_weight_sum") == 0)
    )

    # Suspicious Payment Indicator: identifiers alone NEVER imply suspicion.
    if pay_insufficient and not modes and not observed_ids and not gw_activity_seen:
        suspicious_str = "Unknown"
    elif payment_red_flags:
        suspicious_str = "Yes"
    else:
        suspicious_str = "No"

    # Gateway authorization tri-state:
    #   Authorized intelligence confirms unauthorized -> "Yes" (citing source)
    #   Unidentified / unverified mismatch activity   -> "Requires Verification"
    #   Recognized authorized gateway (or none seen)  -> "No" (or "Unknown" if no evidence)
    p08_flag = next((f for f in all_flags if f.get("id") == "P08"), None)
    source = pay_snap.get("gateway_unauthorised_source")
    unauth_source = (source.strip() or None) if isinstance(source, str) else None
    raw_status = str(
        pay_snap.get("gateway_unauthorised_status")
        or pay_snap.get("illegal_unauthorised_gateway")
        or ""
    ).strip()

    # Older assessments could trigger P08 for unidentified gateways alone.
    flagged_unauthorised = (
        (p08_flag and p08_flag.get("triggered"))
        or pay_snap.get("gateway_unauthorised") is True
        or raw_status == "Yes"
    )
    if flagged_unauthorised:
        illegal_unauth = "Yes" if unauth_source else "Requires Verification"
    elif pay_insufficient and not gw_activity_seen and not modes and not observed_ids:
        illegal_unauth = "Unknown"
    elif gw_unidentified or raw_status == "Requires Verification":
        illegal_unauth = "Requires Verification"
    elif gw_identified:
        illegal_unauth = "No"
    elif raw_status == "Unknown":
        illegal_unauth = "Unknown"
    else:
        illegal_unauth = "No"

    gateway_display = (
        "Unknown"
        if (pay_insufficient and not gw_activity_seen and not modes and not observed_ids)
        else ("Identified" if gw_identified else "Not Identified")
    )
    beneficiary_display = (
        "Unknown"
        if (pay_insufficient and not modes and not observed_ids)
        else (
            str(pay_snap.get("beneficiary_information"))
            if pay_snap.get("beneficiary_information")
            else ("Visible" if observed_ids else "Not Visible")
        )
    )
    anonymous = pay_snap.get("anonymous_transfer")
    anon_val = anonymous if has_assessment and isinstance(anonymous, bool) else None

    return PaymentSemantics(
        payment_gateway=gateway_display,
        illegal_unauthorised_gateway=illegal_unauth,
        gateway_unauthorised_source=unauth_source,
        beneficiary_information=beneficiary_display,
        anonymous_transfer=anon_val,
        suspicious_payment_indicator=suspicious_str,
        observed_payment_identifiers=tuple(str(x) for x in observed_ids),
    )


@dataclass(frozen=True)
class EvidenceTrustReport:
    """Result of full cryptographic & policy evaluation for capture evidence (D-F02)."""

    status: EvidenceStatus
    available: bool
    artefact_count: int
    verified_artefact_count: int
    integrity_error: str | None
    qr_artifact_ids: tuple[str, ...]
    ocr_artifact_ids: tuple[str, ...]
    earlier_capture_id: str | None

    @property
    def label(self) -> str:
        return EVIDENCE_STATUS_LABELS[self.status]


async def _find_verified_earlier_capture(
    session: AsyncSession,
    *,
    indicator_id: UUID,
    exclude_capture_id: UUID | None,
) -> UUID | None:
    from trace_api.routes.evidence import capture_index

    stmt = select(Capture).where(Capture.indicator_id == indicator_id)
    if exclude_capture_id is not None:
        stmt = stmt.where(Capture.id != exclude_capture_id)
    caps = (await session.execute(stmt.order_by(Capture.captured_at.desc()).limit(5))).scalars()
    for earlier in caps:
        try:
            await capture_index(session, earlier)
            return earlier.id
        except Exception as exc:
            log.debug(
                "Earlier capture %s failed integrity check: %s",
                earlier.id,
                type(exc).__name__,
            )
            continue
    return None


async def evaluate_evidence_trust(
    session: AsyncSession,
    *,
    indicator_id: UUID,
    bound_capture: Capture | None,
    latest_capture: Capture | None,
    authorized: bool,
) -> EvidenceTrustReport:
    """Evaluate all 7 evidence trust states without ever trusting artefact_count > 0."""
    if not authorized:
        return EvidenceTrustReport(
            status=EvidenceStatus.UNAUTHORIZED,
            available=False,
            artefact_count=0,
            verified_artefact_count=0,
            integrity_error="Unauthorized role or out-of-scope principal",
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=None,
        )

    from trace_api.routes.evidence import capture_index

    target_cap = bound_capture or latest_capture
    if target_cap is None:
        return EvidenceTrustReport(
            status=EvidenceStatus.MISSING,
            available=False,
            artefact_count=0,
            verified_artefact_count=0,
            integrity_error=None,
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=None,
        )

    # If a newer capture exists than the assessment's bound capture and the newer capture
    # has no verified evidence of its own, surface EARLIER_CAPTURE_ONLY explicitly.
    if (
        bound_capture is not None
        and latest_capture is not None
        and latest_capture.id != bound_capture.id
    ):
        newer_arts = (
            await session.scalars(select(Artifact).where(Artifact.capture_id == latest_capture.id))
        ).all()
        newer_verified = False
        if newer_arts and not any(
            a.quarantine_status in ("quarantined", "infected", "blocked") for a in newer_arts
        ):
            try:
                await capture_index(session, latest_capture)
                newer_verified = True
            except Exception:
                newer_verified = False
        if not newer_verified:
            try:
                await capture_index(session, bound_capture)
                return EvidenceTrustReport(
                    status=EvidenceStatus.EARLIER_CAPTURE_ONLY,
                    available=False,
                    artefact_count=len(newer_arts),
                    verified_artefact_count=0,
                    integrity_error=(
                        "Latest capture lacks verified evidence; only earlier capture verified"
                    ),
                    qr_artifact_ids=(),
                    ocr_artifact_ids=(),
                    earlier_capture_id=str(bound_capture.id),
                )
            except Exception as exc:
                log.debug(
                    "Bound capture %s failed fallback integrity check: %s",
                    bound_capture.id,
                    type(exc).__name__,
                )

    artifacts = list(
        await session.scalars(
            select(Artifact)
            .where(Artifact.capture_id == target_cap.id)
            .order_by(Artifact.artifact_type, Artifact.sha256, Artifact.id)
        )
    )
    if not artifacts:
        earlier_id = await _find_verified_earlier_capture(
            session, indicator_id=indicator_id, exclude_capture_id=target_cap.id
        )
        return EvidenceTrustReport(
            status=(
                EvidenceStatus.EARLIER_CAPTURE_ONLY
                if earlier_id is not None
                else EvidenceStatus.MISSING
            ),
            available=False,
            artefact_count=0,
            verified_artefact_count=0,
            integrity_error=None,
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=str(earlier_id) if earlier_id is not None else None,
        )

    quarantined = [
        a for a in artifacts if a.quarantine_status in ("quarantined", "infected", "blocked")
    ]
    if quarantined:
        return EvidenceTrustReport(
            status=EvidenceStatus.QUARANTINED,
            available=False,
            artefact_count=len(artifacts),
            verified_artefact_count=0,
            integrity_error=f"{len(quarantined)} artefact(s) quarantined",
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=None,
        )

    pending = [a for a in artifacts if a.quarantine_status == "pending"]
    if pending:
        return EvidenceTrustReport(
            status=EvidenceStatus.PENDING_VERIFICATION,
            available=False,
            artefact_count=len(artifacts),
            verified_artefact_count=0,
            integrity_error=f"{len(pending)} artefact(s) pending scan/verification",
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=None,
        )

    try:
        idx = await capture_index(session, target_cap)
    except Exception as exc:
        earlier_id = await _find_verified_earlier_capture(
            session, indicator_id=indicator_id, exclude_capture_id=target_cap.id
        )
        return EvidenceTrustReport(
            status=EvidenceStatus.FAILED_INTEGRITY,
            available=False,
            artefact_count=len(artifacts),
            verified_artefact_count=0,
            integrity_error=str(exc) or "Manifest or digest verification failed",
            qr_artifact_ids=(),
            ocr_artifact_ids=(),
            earlier_capture_id=str(earlier_id) if earlier_id is not None else None,
        )

    idx_artifacts = idx.get("artifacts", [])
    qr_ids = tuple(
        str(a["id"])
        for a in idx_artifacts
        if str(a.get("kind", "")).startswith("qr") and a.get("downloadable")
    )
    ocr_ids = tuple(
        str(a["id"])
        for a in idx_artifacts
        if str(a.get("kind", "")).startswith("ocr") and a.get("downloadable")
    )
    return EvidenceTrustReport(
        status=EvidenceStatus.AVAILABLE_VERIFIED,
        available=True,
        artefact_count=len(idx_artifacts),
        verified_artefact_count=len(idx_artifacts),
        integrity_error=None,
        qr_artifact_ids=qr_ids,
        ocr_artifact_ids=ocr_ids,
        earlier_capture_id=None,
    )


@dataclass(frozen=True)
class InvestigationBinding:
    """Explicit Assessment -> Capture binding & review freshness state (D-F03)."""

    bound_capture: Capture | None
    latest_capture: Capture | None
    review_freshness: str
    pending_reassessment: bool
    stale_reason: str | None


def _parse_uuid_safe(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return UUID(value.strip())
        except ValueError:
            return None
    return None


async def resolve_investigation_binding(
    session: AsyncSession,
    *,
    indicator: Indicator,
    assessment: Assessment | None,
) -> InvestigationBinding:
    """Resolve the capture bound to an assessment separately from the latest capture."""
    latest_cap = (
        (
            await session.execute(
                select(Capture)
                .where(Capture.indicator_id == indicator.id)
                .order_by(Capture.captured_at.desc(), Capture.id.desc())
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if assessment is None:
        return InvestigationBinding(
            bound_capture=latest_cap,
            latest_capture=latest_cap,
            review_freshness="current",
            pending_reassessment=False,
            stale_reason=None,
        )

    rat = dict(assessment.rationale or {})
    bound_cap_id = assessment.capture_id or _parse_uuid_safe(rat.get("capture_id"))
    bound_cap: Capture | None = None
    if bound_cap_id is not None:
        cand = await session.get(Capture, bound_cap_id)
        if cand is not None and cand.indicator_id == indicator.id:
            bound_cap = cand

    # Determine whether a newer capture supersedes the assessment's bound capture.
    if bound_cap is not None and latest_cap is not None and latest_cap.id != bound_cap.id:
        is_newer = (latest_cap.captured_at > bound_cap.captured_at) or (
            latest_cap.captured_at == bound_cap.captured_at and latest_cap.id != bound_cap.id
        )
        if is_newer:
            # Check if any material monitoring alert references this newer capture.
            alerts = (
                await session.scalars(
                    select(Alert)
                    .where(Alert.indicator_id == indicator.id)
                    .order_by(Alert.created_at.desc())
                    .limit(10)
                )
            ).all()
            material_alert = next(
                (
                    al
                    for al in alerts
                    if str((al.details or {}).get("capture", "")) == str(latest_cap.id)
                    and (
                        bool((al.details or {}).get("changed_dimensions"))
                        or bool((al.details or {}).get("diff"))
                    )
                ),
                None,
            )
            if material_alert is not None:
                return InvestigationBinding(
                    bound_capture=bound_cap,
                    latest_capture=latest_cap,
                    review_freshness="stale_material_change",
                    pending_reassessment=True,
                    stale_reason=(
                        f"Material monitoring change detected on capture {latest_cap.id} "
                        f"after assessment bound to {bound_cap.id}"
                    ),
                )
            return InvestigationBinding(
                bound_capture=bound_cap,
                latest_capture=latest_cap,
                review_freshness="stale_new_capture",
                pending_reassessment=True,
                stale_reason=(
                    f"Newer capture {latest_cap.id} recorded after assessment bound "
                    f"to {bound_cap.id}"
                ),
            )

    return InvestigationBinding(
        bound_capture=bound_cap,
        latest_capture=latest_cap,
        review_freshness="current",
        pending_reassessment=False,
        stale_reason=None,
    )


def build_section_c_projection(
    *,
    indicator: Indicator,
    complaint_ids: Sequence[str],
    assessment: Assessment | None,
    verification: Verification | None,
    binding: InvestigationBinding,
    ev_trust: EvidenceTrustReport,
    observations: Sequence[Observation],
    blacklist_obs: Observation | None = None,
    blacklist_source: str | None = None,
    input_url: str | None = None,
    notice_blocked: bool = False,
) -> dict[str, Any]:
    """Single authoritative 24-field Section C projection shared by API, UI, CSV, and XLSX."""
    bound_cap = binding.bound_capture
    latest_cap = binding.latest_capture
    rat = dict(assessment.rationale or {}) if assessment else {}
    snap = dict(rat.get("input_snapshot") or {})
    pay_snap = dict(snap.get("payment") or {})
    dom_snap = dict(snap.get("domain") or {})
    cls_payload = dict(rat.get("classification") or {})
    pay_bd = dict(rat.get("payment") or {})
    overall_bd = dict(rat.get("overall") or {})

    domain_val = urlsplit(indicator.canonical_value).hostname or indicator.canonical_value
    all_flags = list(overall_bd.get("flags") or [])
    payment_red_flags = [
        str(f["id"]) for f in all_flags if f.get("group") == "payment" and f.get("triggered")
    ]
    website_red_flags = [
        str(f["id"]) for f in all_flags if f.get("group") != "payment" and f.get("triggered")
    ]

    if blacklist_obs is None and blacklist_source is None:
        bl_obs, bl_source = select_matching_blacklist_observation(
            observations, indicator.blacklist_status
        )
    else:
        bl_obs, bl_source = blacklist_obs, blacklist_source
    if not indicator.blacklist_status or indicator.blacklist_status.strip().lower() == "unknown":
        bl_source = None
    bl_payload = dict(bl_obs.payload or {}) if bl_obs is not None else {}

    dom_observations = sorted(
        (
            o
            for o in observations
            if o.observation_type in ("domain_intel", "dns", "rdap", "tls", "historical_dns")
        ),
        key=lambda o: (o.observed_at, str(o.id)),
    )
    dom_obs_merged: dict[str, Any] = {}
    dom_records: dict[str, Any] = {}
    dom_sources: list[str] = []
    current_dns_at = None
    for do in dom_observations:  # oldest -> newest so latest wins
        p = dict(do.payload or {})
        raw_det = p.get("details")
        det: dict[str, Any] = raw_det if isinstance(raw_det, dict) else {}
        merged_p = {**det, **{k: v for k, v in p.items() if k != "details"}}
        if do.observation_type == "historical_dns":
            # A later history lookup must not refresh or replace current infrastructure.
            history = merged_p.get("historical_ips") or merged_p.get("historical_dns_ip")
            if isinstance(history, list) and history:
                dom_obs_merged["historical_ips"] = history
            continue
        current_dns_at = do.observed_at
        dom_obs_merged.update({k: v for k, v in merged_p.items() if v not in (None, "", [], {})})
        if isinstance(p.get("records"), dict):
            for rk, rv in p["records"].items():
                if rv:
                    dom_records[rk] = rv
        if do.source and do.source not in dom_sources:
            dom_sources.append(do.source)

    created_at = (
        dom_snap.get("created_at")
        or dom_obs_merged.get("created_at")
        or dom_obs_merged.get("registration_date")
        or dom_obs_merged.get("created")
    )
    raw_explicit_age = dom_snap.get("domain_age_days")
    if raw_explicit_age is None:
        raw_explicit_age = dom_obs_merged.get("domain_age_days")
    domain_age_days = compute_domain_age_days(
        created_at,
        explicit_age_days=raw_explicit_age,
        as_of=assessment.created_at if assessment else None,
    )

    asn_list = (
        dom_obs_merged.get("asn_geo") if isinstance(dom_obs_merged.get("asn_geo"), list) else []
    )
    asn_first = asn_list[0] if asn_list and isinstance(asn_list[0], dict) else {}
    tls_raw = dom_obs_merged.get("tls")
    tls_obj: dict[str, Any] = tls_raw if isinstance(tls_raw, dict) else {}
    hosting_ips = [str(ip) for ip in (dom_snap.get("ips") or dom_obs_merged.get("ips") or [])]
    gateways = [str(g) for g in (pay_snap.get("gateways") or [])]

    def _dom_val(*keys: str, record_type: str | None = None) -> Any:
        for src in (dom_snap, dom_obs_merged):
            for key in keys:
                val = src.get(key)
                if val:
                    return val
        if record_type and dom_records.get(record_type):
            return dom_records[record_type]
        return None

    nameservers = list(_dom_val("nameservers", record_type="NS") or [])
    mx_records = list(_dom_val("mx_records", "mx", record_type="MX") or [])
    pay_insufficient = (
        assessment is None
        or bool(pay_bd.get("insufficient_evidence"))
        or (pay_bd.get("applicable_weight_sum") == 0)
    )
    overall_insufficient = (
        assessment is None
        or bool(bound_cap and bound_cap.failure_code)
        or bool(overall_bd.get("insufficient_evidence"))
        or (overall_bd.get("applicable_weight_sum") == 0)
    )
    pay_sem = evaluate_payment_semantics(
        has_assessment=assessment is not None,
        pay_snap=pay_snap,
        pay_bd=pay_bd,
        payment_red_flags=payment_red_flags,
        all_flags=all_flags,
    )
    cls_conf_raw = cls_payload.get("confidence")
    ai_conf = (
        None
        if (assessment is None or cls_conf_raw is None or overall_insufficient)
        else float(cls_conf_raw)
    )
    applicable_count = int(overall_bd.get("applicable_count", 0) or 0)
    triggered_count = len(payment_red_flags) + len(website_red_flags)
    raw_pct = (
        None
        if (overall_insufficient or applicable_count <= 0)
        else round((triggered_count / applicable_count) * 100.0, 2)
    )
    red_flag_pct = (
        None
        if overall_insufficient
        else float(assessment.risk_score if assessment is not None else 0.0)
    )
    action = rat.get("recommended_action", "verify" if overall_insufficient else "monitor")
    unsafe_notice = action == "notice" and (
        notice_blocked
        or assessment is None
        or assessment.verification_status != "confirmed"
        or verification is None
        or verification.decision != "confirmed"
        or binding.review_freshness != "current"
        or binding.pending_reassessment
        or not ev_trust.available
        or overall_insufficient
        or indicator.is_whitelisted
        or assessment.whitelisted_conflict
        or assessment.fraud_category in ("benign_legitimate", "suspicious_undetermined")
    )
    if unsafe_notice or (bound_cap and bound_cap.failure_code):
        action = "verify"
    fraud_type_verified = (
        rat.get("human_verified_category") or assessment.fraud_category
        if assessment is not None and assessment.verification_status == "confirmed"
        else None
    )
    human_ver_status = assessment.verification_status if assessment is not None else "pending"
    domain_intel_ts = format_utc_z(current_dns_at) if current_dns_at else None

    return {
        "indicator_id": str(indicator.id),
        "complaint_ids": list(dict.fromkeys(complaint_ids)),
        "indicator_type": indicator.indicator_type,
        "canonical_value": indicator.canonical_value,
        "url": input_url or indicator.canonical_value,
        "final_url": bound_cap.final_url if bound_cap else None,
        "domain": domain_val,
        "website_type_ai": cls_payload.get("website_type") or None,
        "fraud_type_ai": cls_payload.get("fraud_type") or cls_payload.get("primary_category"),
        "website_type_verified": None,
        "fraud_type_verified": fraud_type_verified,
        "fraud_category": assessment.fraud_category if assessment is not None else None,
        "registry_status": indicator.registry_status,
        "blacklist_status": indicator.blacklist_status,
        "blacklist_source": bl_source,
        "blacklist_observed_at": format_utc_z(bl_obs.observed_at) if bl_obs is not None else None,
        "blacklist_reason": bl_payload.get("reason") or bl_payload.get("threat"),
        "blacklist_confidence": bl_payload.get("confidence") or bl_payload.get("admiralty_grade"),
        "domain_age_days": domain_age_days,
        "domain_created_at": created_at,
        "domain_expiry_date": _dom_val(
            "expiry_date", "domain_expiry_date", "expires_at", "expiration_date"
        ),
        "domain_status": _dom_val("domain_status", "status") or [],
        "registrar": _dom_val("registrar"),
        "registrar_abuse_email": _dom_val("registrar_abuse_email", "abuse_contact"),
        "nameservers": nameservers,
        "mx_records": mx_records,
        "hosting_ips": hosting_ips,
        "historical_dns_ip": list(_dom_val("historical_ips", "historical_dns_ip") or []),
        "hosting_provider": _dom_val("hosting_provider") or asn_first.get("org"),
        "hosting_asn": _dom_val("hosting_asn", "asn") or asn_first.get("asn"),
        "cdn_provider": _dom_val("cdn_provider", "cdn", "cdn_waf"),
        "tls_issuer": _dom_val("tls_issuer", "certificate_issuer") or tls_obj.get("issuer"),
        "tls_valid_until": (
            _dom_val("tls_valid_until", "certificate_valid_until") or tls_obj.get("not_after")
        ),
        "domain_intel_sources": dom_sources,
        "domain_intel_timestamp": domain_intel_ts,
        "payment_modes": [str(m) for m in (pay_snap.get("modes") or [])],
        "payment_gateway": pay_sem.payment_gateway,
        "payment_gateway_names": gateways,
        "gateway_domain": pay_snap.get("gateway_domain"),
        "beneficiary_information": pay_sem.beneficiary_information,
        "anonymous_transfer": pay_sem.anonymous_transfer,
        "illegal_unauthorised_gateway": pay_sem.illegal_unauthorised_gateway,
        "gateway_unauthorised_source": pay_sem.gateway_unauthorised_source,
        "suspicious_payment_indicator": pay_sem.suspicious_payment_indicator,
        "suspicious_payment_indicators": list(pay_sem.observed_payment_identifiers),
        "payment_red_flags": payment_red_flags,
        "payment_red_flag_count": len(payment_red_flags),
        "payment_red_flag_explanations": build_payment_flag_explanations(all_flags),
        "website_red_flags": website_red_flags,
        "website_red_flag_count": len(website_red_flags),
        "payment_risk_percentage": (
            None if pay_insufficient else float(pay_bd.get("percentage", 0.0) or 0.0)
        ),
        "red_flag_percentage": red_flag_pct,
        "risk_score": red_flag_pct,
        "triggered_criteria_count": triggered_count,
        "applicable_criteria_count": applicable_count,
        "raw_red_flag_percentage": raw_pct,
        "weighted_risk_score": (
            None if overall_insufficient else float(overall_bd.get("weighted_score", 0.0) or 0.0)
        ),
        "applicable_weight_sum": (
            None
            if overall_insufficient
            else float(overall_bd.get("applicable_weight_sum", 0.0) or 0.0)
        ),
        "risk_level": (
            "unknown" if overall_insufficient else str(rat.get("final_level", "low")).lower()
        ),
        "ai_confidence": ai_conf,
        "http_status": bound_cap.http_status if bound_cap else None,
        "failure_code": bound_cap.failure_code if bound_cap else None,
        "failure_detail": bound_cap.failure_detail if bound_cap else None,
        "title": bound_cap.title if bound_cap else None,
        "redirect_chain": list(bound_cap.redirect_chain or []) if bound_cap else [],
        "page_flags": dict(bound_cap.page_flags or {}) if bound_cap else {},
        # A signed error page documents the failure, not the requested site content.
        "evidence_available": ev_trust.available and not (bound_cap and bound_cap.failure_code),
        "evidence_status": ev_trust.status.value,
        "evidence_status_label": ev_trust.label,
        "evidence_artefact_count": ev_trust.artefact_count,
        "evidence_verified_artefact_count": ev_trust.verified_artefact_count,
        "evidence_integrity_error": ev_trust.integrity_error,
        "qr_artifact_ids": list(ev_trust.qr_artifact_ids),
        "ocr_artifact_ids": list(ev_trust.ocr_artifact_ids),
        "earlier_capture_id": ev_trust.earlier_capture_id,
        "bound_capture_id": str(bound_cap.id) if bound_cap else None,
        "latest_capture_id": str(latest_cap.id) if latest_cap else None,
        "review_freshness": binding.review_freshness,
        "pending_reassessment": binding.pending_reassessment,
        "stale_reason": binding.stale_reason,
        "human_verification_status": human_ver_status,
        "verification_status": human_ver_status,
        "reviewer_remarks": verification.notes if verification is not None else "",
        "action_recommended": action,
        "captured_at": format_utc_z(bound_cap.captured_at) if bound_cap else None,
        "ruleset_version": assessment.ruleset_version if assessment else None,
        "complaint_count": indicator.complaint_count,
        "cluster_id": str(indicator.cluster_id) if indicator.cluster_id else None,
        "first_seen_at": format_utc_z(indicator.first_seen_at),
        "last_seen_at": format_utc_z(indicator.last_seen_at),
    }
