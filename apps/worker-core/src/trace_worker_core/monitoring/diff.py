"""11-dimension monitoring diff engine, risk-tiered cadences, & takedown tracking (MON-1..5)."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import xlsxwriter
from pydantic import BaseModel, ConfigDict, Field

TIER_SCHEDULE: dict[str, tuple[str, int]] = {
    "critical": ("0 */6 * * *", 6 * 3600),
    "high": ("0 2 * * *", 24 * 3600),
    "medium": ("0 3 * * 1", 7 * 86400),
    "low": ("0 4 1 * *", 30 * 86400),
    "actioned": ("0 4 1 * *", 30 * 86400),
}


def tier_schedule_for_level(risk_level: str, *, actioned: bool = False) -> tuple[str, str, int]:
    """Return `(tier, cron_expr, interval_seconds)` per MON-2."""
    if actioned:
        cron, sec = TIER_SCHEDULE["actioned"]
        return "actioned", cron, sec
    norm = risk_level.strip().lower()
    if norm not in TIER_SCHEDULE:
        norm = "medium"
    cron, sec = TIER_SCHEDULE[norm]
    return norm, cron, sec


def compute_next_run(now: datetime, interval_seconds: int) -> datetime:
    return now.astimezone(UTC) + timedelta(seconds=interval_seconds)


class MonitorSnapshot(BaseModel):
    """Comparable 11-dimension state snapshot for a monitored indicator (MON-1)."""

    model_config = ConfigDict(extra="forbid")

    indicator_id: str
    domain: str
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # 11 Dimensions (MON-1):
    ips: list[str] = Field(default_factory=list)
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    hosting_provider: str = ""
    registrar: str = ""
    tls_fingerprint: str = ""
    content_sha256: str = ""
    normalized_content_sha256: str | None = None
    payment_gateways: list[str] = Field(default_factory=list)
    payment_ids: list[str] = Field(default_factory=list)
    related_domains: list[str] = Field(default_factory=list)
    blacklist_status: str = "not_found"
    http_status: int | None = 200
    available: bool = True
    favicon_mmh3: int | None = None
    dom_simhash: str | None = None
    unavailable_dimensions: list[str] = Field(default_factory=list)
    content_change_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    source_map: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True)
class MandatedAlert:
    severity: str  # low | medium | high | critical
    rule_code: str
    title: str
    details: dict[str, Any]


@dataclass(frozen=True)
class MonitorDiffOutcome:
    changed_dimensions: tuple[str, ...]
    diff: dict[str, Any]
    mandated_alerts: tuple[MandatedAlert, ...]
    time_to_takedown_hours: float | None = None
    unavailable_dimensions: tuple[str, ...] = ()
    suppressed_dimensions: tuple[str, ...] = ()


def _sorted_set(vals: list[str]) -> list[str]:
    return sorted({v.strip().lower() for v in vals if v.strip()})


def _utc_z(dt: datetime) -> str:
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


_DEFAULT_DIM_SOURCES: dict[str, str] = {
    "ip": "domain_intel",
    "dns": "domain_intel",
    "hosting": "domain_intel",
    "registrar": "domain_intel",
    "certificate": "domain_intel",
    "content": "enclave_capture",
    "payment_gateway": "payment_intel",
    "payment_identifiers": "payment_intel",
    "new_related_domains": "graph_correlation",
    "blacklist_status": "threat_intel",
    "availability": "enclave_capture",
}


def compute_monitor_diff(
    prev: MonitorSnapshot,
    curr: MonitorSnapshot,
    *,
    actioned: bool = False,
    notice_issued_at: datetime | None = None,
    known_actioned_fingerprints: list[dict[str, Any]] | None = None,
    content_change_threshold: float = 0.15,
) -> MonitorDiffOutcome:
    """Compare two MonitorSnapshots across all 11 dimensions and generate deterministic alerts."""
    diff: dict[str, Any] = {}
    changed: list[str] = []
    unavailable: list[str] = []
    suppressed: list[str] = []
    alerts: list[MandatedAlert] = []
    unavail_set = {d.strip().lower() for d in curr.unavailable_dimensions if d.strip()}
    unavail_set.update(d.strip().lower() for d in prev.unavailable_dimensions)
    # An outage is not evidence of removed payment IDs, links or page content.
    if not prev.available or not curr.available:
        unavail_set.update(
            ("content", "payment_gateway", "payment_identifiers", "new_related_domains")
        )
    if prev.blacklist_status.lower() == "unknown":
        unavail_set.add("blacklist_status")
    ts_z = _utc_z(curr.captured_at)

    def _source(dim: str) -> str:
        return curr.source_map.get(dim) or _DEFAULT_DIM_SOURCES.get(dim, "monitoring")

    def _diff_list(dim: str, a: list[str], b: list[str]) -> None:
        if dim in unavail_set:
            unavailable.append(dim)
            return
        sa, sb = _sorted_set(a), _sorted_set(b)
        if sa != sb:
            changed.append(dim)
            diff[dim] = {
                "before": sa,
                "after": sb,
                "old_value": sa,
                "new_value": sb,
                "source": _source(dim),
                "timestamp": ts_z,
                "added": sorted(set(sb) - set(sa)),
                "removed": sorted(set(sa) - set(sb)),
            }

    def _diff_scalar(dim: str, a: Any, b: Any) -> None:
        if dim in unavail_set:
            unavailable.append(dim)
            return
        if a != b:
            changed.append(dim)
            diff[dim] = {
                "before": a,
                "after": b,
                "old_value": a,
                "new_value": b,
                "source": _source(dim),
                "timestamp": ts_z,
            }

    _diff_list("ip", prev.ips, curr.ips)
    if "dns" in unavail_set:
        unavailable.append("dns")
    elif {k: _sorted_set(v) for k, v in prev.dns_records.items()} != {
        k: _sorted_set(v) for k, v in curr.dns_records.items()
    }:
        changed.append("dns")
        diff["dns"] = {
            "before": prev.dns_records,
            "after": curr.dns_records,
            "old_value": prev.dns_records,
            "new_value": curr.dns_records,
            "source": _source("dns"),
            "timestamp": ts_z,
        }
    _diff_scalar("hosting", prev.hosting_provider, curr.hosting_provider)
    _diff_scalar("registrar", prev.registrar, curr.registrar)
    _diff_scalar("certificate", prev.tls_fingerprint, curr.tls_fingerprint)
    if "content" in unavail_set:
        unavailable.append("content")
    elif prev.content_sha256 != curr.content_sha256:
        if (
            curr.normalized_content_sha256
            and curr.normalized_content_sha256 == prev.normalized_content_sha256
        ) or (
            curr.content_change_ratio is not None
            and curr.content_change_ratio < content_change_threshold
        ):
            suppressed.append("content")
        else:
            changed.append("content")
            diff["content"] = {
                "before": prev.content_sha256,
                "after": curr.content_sha256,
                "old_value": prev.content_sha256,
                "new_value": curr.content_sha256,
                "source": _source("content"),
                "timestamp": ts_z,
            }
    _diff_list("payment_gateway", prev.payment_gateways, curr.payment_gateways)
    _diff_list("payment_identifiers", prev.payment_ids, curr.payment_ids)
    _diff_list("new_related_domains", prev.related_domains, curr.related_domains)
    if "blacklist_status" in unavail_set or (
        curr.blacklist_status.strip().lower() == "unknown"
        and prev.blacklist_status.strip().lower() != "unknown"
    ):
        unavailable.append("blacklist_status")
    else:
        _diff_scalar("blacklist_status", prev.blacklist_status, curr.blacklist_status)
    if "availability" in unavail_set:
        unavailable.append("availability")
    elif prev.available != curr.available or prev.http_status != curr.http_status:
        old_avail = {"available": prev.available, "http_status": prev.http_status}
        new_avail = {"available": curr.available, "http_status": curr.http_status}
        transition = (
            "outage"
            if (prev.available and not curr.available)
            else "recovery"
            if (not prev.available and curr.available)
            else "status_change"
        )
        changed.append("availability")
        diff["availability"] = {
            "before_available": prev.available,
            "after_available": curr.available,
            "before_status": prev.http_status,
            "after_status": curr.http_status,
            "transition": transition,
            "old_value": old_avail,
            "new_value": new_avail,
            "source": _source("availability"),
            "timestamp": ts_z,
        }

    # Deterministic rule-mandated alerts (PRD Sec 5: NEVER suppressed by LLM triage)
    if "payment_identifiers" in diff:
        alerts.append(
            MandatedAlert(
                severity="high",
                rule_code="MON_PAYMENT_ID_CHANGED",
                title=f"Payment identifiers rotated on {curr.domain}",
                details=diff["payment_identifiers"],
            )
        )
    if "payment_gateway" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_GATEWAY_CHANGED",
                title=f"Payment gateway changed on {curr.domain}",
                details=diff["payment_gateway"],
            )
        )
    if "ip" in diff or "dns" in diff or "certificate" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_INFRA_CHANGED",
                title=f"Infrastructure/TLS changed on {curr.domain}",
                details={k: diff[k] for k in ("ip", "dns", "certificate") if k in diff},
            )
        )
    if "hosting" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_HOSTING_CHANGED",
                title=f"Hosting provider changed on {curr.domain}",
                details=diff["hosting"],
            )
        )
    if "registrar" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_REGISTRAR_CHANGED",
                title=f"Registrar changed on {curr.domain}",
                details=diff["registrar"],
            )
        )
    if "content" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_CONTENT_CHANGED",
                title=f"Website content hash changed on {curr.domain}",
                details=diff["content"],
            )
        )
    if "new_related_domains" in diff:
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_RELATED_DOMAIN_ADDED",
                title=f"New related domain linked to {curr.domain}",
                details=diff["new_related_domains"],
            )
        )
    if "blacklist_status" in diff and curr.blacklist_status in (
        "confirmed_blacklisted",
        "reported",
    ):
        alerts.append(
            MandatedAlert(
                severity="high",
                rule_code="MON_BLACKLIST_ESCALATED",
                title=f"Blacklist hit detected for {curr.domain}",
                details=diff["blacklist_status"],
            )
        )
    elif "blacklist_status" in diff:
        alerts.append(
            MandatedAlert(
                severity="low",
                rule_code="MON_BLACKLIST_CHANGED",
                title=f"Blacklist status updated on {curr.domain}",
                details=diff["blacklist_status"],
            )
        )

    # Post-notice tracking (MON-5): takedown latency & resurrection detection
    takedown_hours: float | None = None
    if actioned and prev.available and not curr.available:
        if notice_issued_at is not None:
            delta_s = (
                curr.captured_at.astimezone(UTC) - notice_issued_at.astimezone(UTC)
            ).total_seconds()
            takedown_hours = round(max(0.0, delta_s / 3600.0), 2)
        alerts.append(
            MandatedAlert(
                severity="low",
                rule_code="MON_POST_NOTICE_TAKEDOWN",
                title=f"Actioned site {curr.domain} became unavailable",
                details={
                    "http_status": curr.http_status,
                    "time_to_takedown_hours": takedown_hours,
                },
            )
        )
    elif actioned and not prev.available and curr.available:
        alerts.append(
            MandatedAlert(
                severity="critical",
                rule_code="MON_SITE_RESURRECTED",
                title=f"Actioned site {curr.domain} reappeared online",
                details={"http_status": curr.http_status},
            )
        )
    elif not actioned and "availability" in diff:
        transition = diff["availability"].get("transition")
        if transition == "outage":
            avail_title = f"Website became unavailable on {curr.domain}"
        elif transition == "recovery":
            avail_title = f"Website recovered online on {curr.domain}"
        else:
            avail_title = f"Availability changed on {curr.domain}"
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_AVAILABILITY_CHANGED",
                title=avail_title,
                details=diff["availability"],
            )
        )

    # Reappearance under a new domain sharing kit hash or VPA with an actioned site (MON-5)
    curr_ids = set(_sorted_set(curr.payment_ids))
    for known in known_actioned_fingerprints or []:
        old_domain = str(known.get("domain", "")).lower()
        if not old_domain or old_domain == curr.domain.lower():
            continue
        shared_ids = sorted(curr_ids & set(_sorted_set(known.get("payment_ids", []))))
        same_fav = (
            curr.favicon_mmh3 is not None
            and known.get("favicon_mmh3") is not None
            and curr.favicon_mmh3 == known.get("favicon_mmh3")
        )
        same_dom = (
            curr.dom_simhash is not None
            and known.get("dom_simhash") is not None
            and curr.dom_simhash == known.get("dom_simhash")
        )
        if shared_ids or same_fav or same_dom:
            alerts.append(
                MandatedAlert(
                    severity="critical",
                    rule_code="MON_REAPPEARANCE_NEW_DOMAIN",
                    title=f"Actioned kit/VPA reappeared on {curr.domain} (from {old_domain})",
                    details={
                        "actioned_domain": old_domain,
                        "reappeared_domain": curr.domain,
                        "shared_payment_ids": shared_ids,
                        "shared_favicon_mmh3": same_fav,
                        "shared_dom_simhash": same_dom,
                    },
                )
            )

    return MonitorDiffOutcome(
        changed_dimensions=tuple(changed),
        diff=diff,
        mandated_alerts=tuple(alerts),
        time_to_takedown_hours=takedown_hours,
        unavailable_dimensions=tuple(unavailable),
        suppressed_dimensions=tuple(suppressed),
    )


def _safe_export_cell(val: object) -> str:
    s = "" if val is None else str(val)
    return f"'{s}" if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


def export_alerts_csv(rows: list[dict[str, Any]]) -> bytes:
    """Export monitoring alerts as UTF-8 CSV (MON-6)."""
    buf = io.StringIO()
    cols = [
        "id",
        "indicator_id",
        "canonical_value",
        "severity",
        "title",
        "acknowledged_by",
        "created_at",
        "details",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _safe_export_cell(row.get(k, "")) for k in cols})
    return buf.getvalue().encode("utf-8")


def export_alerts_xlsx(rows: list[dict[str, Any]]) -> bytes:
    """Export monitoring alerts as XLSX workbook (MON-6)."""
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {"in_memory": True, "strings_to_formulas": False})
    ws = wb.add_worksheet("MonitoringAlerts")
    cols = [
        "id",
        "indicator_id",
        "canonical_value",
        "severity",
        "title",
        "acknowledged_by",
        "created_at",
        "details",
    ]
    for c_idx, col in enumerate(cols):
        ws.write(0, c_idx, col)
    for r_idx, row in enumerate(rows, start=1):
        for c_idx, col in enumerate(cols):
            ws.write(r_idx, c_idx, _safe_export_cell(row.get(col, "")))
    wb.close()
    return buf.getvalue()
