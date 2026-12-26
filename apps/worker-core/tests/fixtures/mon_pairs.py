"""11 before/after MonitorSnapshot pairs for MO-01 (P3)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from trace_worker_core.monitoring.diff import MonitorSnapshot

FROZEN_T0 = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)
FROZEN_T1 = datetime(2027, 1, 1, 16, 0, 0, tzinfo=UTC)

BASE: dict[str, Any] = {
    "indicator_id": "syn001",
    "domain": "syn001.example.in",
    "ips": ["103.21.244.0"],
    "dns_records": {"A": ["103.21.244.0"], "MX": ["mail.syn001.example.in"]},
    "hosting_provider": "Cloudflare Inc.",
    "registrar": "BigRock Solutions Pvt Ltd",
    "tls_fingerprint": "abc123",
    "content_sha256": "deadbeef",
    "payment_gateways": ["razorpay"],
    "payment_ids": ["pay.scam@ybl"],
    "related_domains": ["syn001-mirror.in"],
    "blacklist_status": "confirmed_blacklisted",
    "http_status": 200,
    "available": True,
    "favicon_mmh3": 42,
}


def snap(t: datetime, **overrides: Any) -> MonitorSnapshot:
    return MonitorSnapshot(captured_at=t, **{**BASE, **overrides})


PAIRS: list[tuple[str, MonitorSnapshot, MonitorSnapshot, bool]] = [
    ("ip_change", snap(FROZEN_T0), snap(FROZEN_T1, ips=["1.2.3.4"]), True),
    ("dns_change", snap(FROZEN_T0), snap(FROZEN_T1, dns_records={"A": ["1.2.3.4"]}), True),
    (
        "hosting_change",
        snap(FROZEN_T0),
        snap(FROZEN_T1, hosting_provider="New Host Ltd"),
        True,
    ),
    ("registrar_change", snap(FROZEN_T0), snap(FROZEN_T1, registrar="GoDaddy LLC"), True),
    ("cert_change", snap(FROZEN_T0), snap(FROZEN_T1, tls_fingerprint="newfingerprint"), True),
    ("content_change", snap(FROZEN_T0), snap(FROZEN_T1, content_sha256="cafebabe"), True),
    ("gateway_change", snap(FROZEN_T0), snap(FROZEN_T1, payment_gateways=["payu"]), True),
    ("payment_id_change", snap(FROZEN_T0), snap(FROZEN_T1, payment_ids=["newupi@okicici"]), True),
    ("domain_change", snap(FROZEN_T0), snap(FROZEN_T1, related_domains=["new-mirror.in"]), True),
    ("blacklist_change", snap(FROZEN_T0), snap(FROZEN_T1, blacklist_status="not_found"), True),
    (
        "availability",
        snap(FROZEN_T0),
        snap(FROZEN_T1, available=False, http_status=None),
        True,
    ),
    ("no_change", snap(FROZEN_T0), snap(FROZEN_T1), False),
]
