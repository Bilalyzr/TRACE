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
    payment_gateways: list[str] = Field(default_factory=list)
    payment_ids: list[str] = Field(default_factory=list)
    related_domains: list[str] = Field(default_factory=list)
    blacklist_status: str = "not_found"
    http_status: int | None = 200
    available: bool = True
    favicon_mmh3: int | None = None
    dom_simhash: str | None = None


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


def _sorted_set(vals: list[str]) -> list[str]:
    return sorted({v.strip().lower() for v in vals if v.strip()})


def compute_monitor_diff(
    prev: MonitorSnapshot,
    curr: MonitorSnapshot,
    *,
    actioned: bool = False,
    notice_issued_at: datetime | None = None,
    known_actioned_fingerprints: list[dict[str, Any]] | None = None,
) -> MonitorDiffOutcome:
    """Compare two MonitorSnapshots across all 11 dimensions and generate deterministic alerts."""
    diff: dict[str, Any] = {}
    changed: list[str] = []
    alerts: list[MandatedAlert] = []

    def _diff_list(dim: str, a: list[str], b: list[str]) -> None:
        sa, sb = _sorted_set(a), _sorted_set(b)
        if sa != sb:
            changed.append(dim)
            diff[dim] = {
                "before": sa,
                "after": sb,
                "added": sorted(set(sb) - set(sa)),
                "removed": sorted(set(sa) - set(sb)),
            }

    def _diff_scalar(dim: str, a: Any, b: Any) -> None:
        if a != b:
            changed.append(dim)
            diff[dim] = {"before": a, "after": b}

    _diff_list("ip", prev.ips, curr.ips)
    if prev.dns_records != curr.dns_records:
        changed.append("dns")
        diff["dns"] = {"before": prev.dns_records, "after": curr.dns_records}
    _diff_scalar("hosting", prev.hosting_provider, curr.hosting_provider)
    _diff_scalar("registrar", prev.registrar, curr.registrar)
    _diff_scalar("certificate", prev.tls_fingerprint, curr.tls_fingerprint)
    _diff_scalar("content", prev.content_sha256, curr.content_sha256)
    _diff_list("payment_gateway", prev.payment_gateways, curr.payment_gateways)
    _diff_list("payment_identifiers", prev.payment_ids, curr.payment_ids)
    _diff_list("new_related_domains", prev.related_domains, curr.related_domains)
    _diff_scalar("blacklist_status", prev.blacklist_status, curr.blacklist_status)
    if prev.available != curr.available or prev.http_status != curr.http_status:
        changed.append("availability")
        diff["availability"] = {
            "before_available": prev.available,
            "after_available": curr.available,
            "before_status": prev.http_status,
            "after_status": curr.http_status,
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
        alerts.append(
            MandatedAlert(
                severity="medium",
                rule_code="MON_AVAILABILITY_CHANGED",
                title=f"Availability changed on {curr.domain}",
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
