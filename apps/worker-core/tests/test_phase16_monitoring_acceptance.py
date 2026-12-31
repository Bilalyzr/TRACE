"""Phase 16 unit acceptance tests for MO-01 / MO-02 (11 dimensions, noise, outage, exports)."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import openpyxl
import pytest
from trace_worker_core.monitoring.diff import (
    TIER_SCHEDULE,
    MonitorSnapshot,
    compute_monitor_diff,
    compute_next_run,
    export_alerts_csv,
    export_alerts_xlsx,
    tier_schedule_for_level,
)

T0 = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)
T1 = datetime(2027, 1, 1, 16, 0, 0, tzinfo=UTC)

BASE: dict[str, Any] = {
    "indicator_id": "ind-p16",
    "domain": "syn001.example.in",
    "ips": ["192.0.2.10"],
    "dns_records": {"A": ["192.0.2.10"], "MX": ["mail.syn001.example.in"]},
    "hosting_provider": "Fixture Host",
    "registrar": "BigRock Solutions Pvt Ltd",
    "tls_fingerprint": "aa11bb22",
    "content_sha256": "deadbeef" * 8,
    "payment_gateways": ["razorpay"],
    "payment_ids": ["pay.scam@ybl"],
    "related_domains": ["syn001-mirror.in"],
    "blacklist_status": "not_found",
    "http_status": 200,
    "available": True,
}


def _snap(ts: datetime, **overrides: Any) -> MonitorSnapshot:
    return MonitorSnapshot(captured_at=ts, **{**BASE, **overrides})


@pytest.mark.parametrize(
    "dim,override,expected_rule",
    [
        ("ip", {"ips": ["198.51.100.20"]}, "MON_INFRA_CHANGED"),
        ("dns", {"dns_records": {"A": ["198.51.100.20"]}}, "MON_INFRA_CHANGED"),
        ("hosting", {"hosting_provider": "New Host Corp"}, "MON_HOSTING_CHANGED"),
        ("registrar", {"registrar": "Other Registrar Ltd"}, "MON_REGISTRAR_CHANGED"),
        ("certificate", {"tls_fingerprint": "cc33dd44"}, "MON_INFRA_CHANGED"),
        (
            "content",
            {"content_sha256": "cafebabe" * 8, "content_change_ratio": 0.42},
            "MON_CONTENT_CHANGED",
        ),
        ("payment_gateway", {"payment_gateways": ["payu"]}, "MON_GATEWAY_CHANGED"),
        ("payment_identifiers", {"payment_ids": ["new@okaxis"]}, "MON_PAYMENT_ID_CHANGED"),
        ("new_related_domains", {"related_domains": ["mirror-2.in"]}, "MON_RELATED_DOMAIN_ADDED"),
        (
            "blacklist_status",
            {"blacklist_status": "confirmed_blacklisted"},
            "MON_BLACKLIST_ESCALATED",
        ),
        ("availability", {"available": False, "http_status": None}, "MON_AVAILABILITY_CHANGED"),
    ],
)
def test_m01_to_m11_independent_dimensions_include_provenance(
    dim: str, override: dict[str, Any], expected_rule: str
) -> None:
    outcome = compute_monitor_diff(_snap(T0), _snap(T1, **override))
    assert outcome.changed_dimensions == (dim,)
    entry = outcome.diff[dim]
    assert "old_value" in entry
    assert "new_value" in entry
    assert entry["source"]
    assert entry["timestamp"] == "2027-01-01T16:00:00Z"
    assert any(a.rule_code == expected_rule for a in outcome.mandated_alerts)


def test_unchanged_baseline_and_minor_noise_suppression() -> None:
    same = compute_monitor_diff(_snap(T0), _snap(T1))
    assert same.changed_dimensions == ()
    assert same.mandated_alerts == ()

    minor = compute_monitor_diff(
        _snap(T0),
        _snap(T1, content_sha256="11223344" * 8, content_change_ratio=0.04),
    )
    assert minor.changed_dimensions == ()
    assert minor.suppressed_dimensions == ("content",)
    assert minor.mandated_alerts == ()


def test_missing_source_distinct_from_confirmed_change() -> None:
    outcome = compute_monitor_diff(
        _snap(T0),
        _snap(
            T1,
            registrar="",
            blacklist_status="unknown",
            unavailable_dimensions=["registrar"],
        ),
    )
    assert outcome.changed_dimensions == ()
    assert outcome.mandated_alerts == ()
    assert set(outcome.unavailable_dimensions) == {"registrar", "blacklist_status"}


def test_outage_vs_recovery_and_actioned_resurrection() -> None:
    outage = compute_monitor_diff(_snap(T0), _snap(T1, available=False, http_status=None))
    assert outage.diff["availability"]["transition"] == "outage"
    assert any(
        a.rule_code == "MON_AVAILABILITY_CHANGED" and "unavailable" in a.title.lower()
        for a in outage.mandated_alerts
    )

    recovered = compute_monitor_diff(
        _snap(T0, available=False, http_status=None), _snap(T1, available=True, http_status=200)
    )
    assert recovered.diff["availability"]["transition"] == "recovery"
    assert any(
        a.rule_code == "MON_AVAILABILITY_CHANGED" and "recovered" in a.title.lower()
        for a in recovered.mandated_alerts
    )

    resurrected = compute_monitor_diff(
        _snap(T0, available=False, http_status=None),
        _snap(T1, available=True, http_status=200),
        actioned=True,
    )
    assert any(
        a.rule_code == "MON_SITE_RESURRECTED" and a.severity == "critical"
        for a in resurrected.mandated_alerts
    )


def test_risk_tier_cadences_match_prd_spec() -> None:
    assert tier_schedule_for_level("critical")[2] == 6 * 3600
    assert tier_schedule_for_level("high")[2] == 24 * 3600
    assert tier_schedule_for_level("medium")[2] == 7 * 86400
    assert tier_schedule_for_level("low")[2] == 30 * 86400
    assert tier_schedule_for_level("low", actioned=True)[2] == 30 * 86400
    assert compute_next_run(T0, TIER_SCHEDULE["critical"][1]) == T0 + timedelta(hours=6)


def test_alert_csv_and_xlsx_exports_match_and_neutralize_formulas() -> None:
    rows = [
        {
            "id": "al-1",
            "indicator_id": "ind-p16",
            "canonical_value": "https://syn001.example.in/",
            "severity": "high",
            "title": "=CMD('calc') Payment identifiers rotated",
            "acknowledged_by": "",
            "created_at": "2027-01-01T16:00:00Z",
            "details": json.dumps(
                {
                    "old_value": ["pay.scam@ybl"],
                    "new_value": ["new@okaxis"],
                    "source": "payment_intel",
                    "timestamp": "2027-01-01T16:00:00Z",
                },
                sort_keys=True,
            ),
        }
    ]
    csv_rows = list(csv.DictReader(io.StringIO(export_alerts_csv(rows).decode("utf-8"))))
    wb = openpyxl.load_workbook(io.BytesIO(export_alerts_xlsx(rows)))
    ws = wb.active
    assert ws is not None
    data = list(ws.iter_rows(values_only=True))
    headers = [str(c) for c in data[0]]
    xlsx_rows = [
        {k: ("" if v is None else str(v)) for k, v in dict(zip(headers, r, strict=True)).items()}
        for r in data[1:]
    ]
    assert len(csv_rows) == len(xlsx_rows) == 1
    assert csv_rows[0] == xlsx_rows[0]
    assert csv_rows[0]["title"].startswith("'=")
    assert csv_rows[0]["created_at"] == "2027-01-01T16:00:00Z"


def test_noise_and_incomplete_baselines() -> None:
    before = _snap(T0, normalized_content_sha256="f" * 64, dns_records={"MX": ["a.test", "b.test"]})
    after = before.model_copy(
        update=dict(
            captured_at=T1, content_sha256="b" * 64, dns_records={"MX": ["b.test", "a.test"]}
        )
    )
    assert compute_monitor_diff(before, after).changed_dimensions == ()
    missing = _snap(T0, registrar="", unavailable_dimensions=["registrar"])
    assert compute_monitor_diff(missing, _snap(T1)).changed_dimensions == ()
    outage = _snap(T1, available=False, http_status=None, payment_ids=[], content_sha256="")
    assert compute_monitor_diff(_snap(T0), outage).changed_dimensions == ("availability",)
