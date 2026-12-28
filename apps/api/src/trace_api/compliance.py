"""Shared Phase 11 compliance evaluators for payment semantics, evidence trust, and freshness."""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.db.models import Alert, Artifact, Assessment, Capture, Indicator, Observation

log = logging.getLogger(__name__)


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
            if (
                target in ("confirmed_blacklisted", "reported", "suspected")
                and matched is True
            ):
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
    unauth_source = str(pay_snap.get("gateway_unauthorised_source") or "").strip() or None
    raw_status = str(
        pay_snap.get("gateway_unauthorised_status")
        or pay_snap.get("illegal_unauthorised_gateway")
        or ""
    ).strip()

    if pay_insufficient and not gw_activity_seen and not modes and not observed_ids:
        illegal_unauth = "Unknown"
    elif (
        (p08_flag and p08_flag.get("triggered"))
        or (pay_snap.get("gateway_unauthorised") is True and unauth_source is not None)
        or (raw_status == "Yes" and unauth_source is not None)
    ):
        illegal_unauth = "Yes"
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
    anon_val: bool | None = (
        None
        if (pay_insufficient and not modes and not observed_ids)
        else bool(pay_snap.get("anonymous_transfer", False))
    )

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
