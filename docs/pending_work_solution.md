# TRACE — Pending Work: Complete Solution Guide

> **Scope:** 6 pending items from the Phase 10 compliance audit.  
> Priority order: P1 items first (demo blockers), then P2 (completeness), then P3 (polish).  
> Every instruction maps to an actual file path and line number already in the repo.

---

## P1-A · Domain Intelligence Connectors
**Requirement:** B(e) · Tests: EN-01, T03  
**Problem:** `trace_connectors/builtin.py` has zero WHOIS/DNS/ASN/SSL connectors. The connector framework (`sdk.py:BaseConnector`) is ready; nothing implements it for domain data.

### Step 1 — Create the mock WHOIS connector

Create `libs/trace_connectors/src/trace_connectors/mock_domain.py`:

```python
"""Deterministic mock domain-intelligence connector for offline demo (EN-01, B(e))."""

from __future__ import annotations
from datetime import date, datetime, UTC

from trace_connectors.sdk import BaseConnector, ConnectorMetadata, ConnectorObservation
from trace_domain import AdmiraltyGrade, IndicatorType


# Fixture table — add more entries as needed for demo
_DOMAIN_FIXTURES: dict[str, dict] = {
    # SYN-001 fixture domain
    "syn001.example.in": {
        "registrar": "BigRock Solutions Pvt Ltd",
        "registrar_abuse_email": "abuse@bigrock.in",
        "created_at": "2024-11-15",
        "expires_at": "2025-11-15",
        "domain_age_days": (date.today() - date(2024, 11, 15)).days,
        "nameservers": ["ns1.bigrock.in", "ns2.bigrock.in"],
        "ips": ["103.21.244.0"],
        "hosting_provider": "Cloudflare Inc.",
        "hosting_asn": "AS13335",
        "tls_issuer": "Let's Encrypt Authority X3",
        "tls_valid_until": "2025-05-01",
        "country": "IN",
    },
    # SYN-002 fixture — unavailable evidence variant
    "syn002-reported.example.in": {
        "registrar": "GoDaddy LLC",
        "registrar_abuse_email": "abuse@godaddy.com",
        "created_at": "2024-08-01",
        "expires_at": "2025-08-01",
        "domain_age_days": (date.today() - date(2024, 8, 1)).days,
        "nameservers": ["ns73.domaincontrol.com", "ns74.domaincontrol.com"],
        "ips": ["34.102.136.180"],
        "hosting_provider": "Google LLC",
        "hosting_asn": "AS15169",
        "tls_issuer": "DigiCert Inc",
        "tls_valid_until": "2025-04-30",
        "country": "IN",
    },
}


class MockDomainConnector(BaseConnector):
    """
    Offline mock for WHOIS + DNS + ASN + SSL data.
    Returns deterministic fixture responses for EN-01 and T03.
    Replace with real WHOIS/RDAP integration before production.
    """

    metadata = ConnectorMetadata(
        name="mock_domain_intel",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Offline fixture mock — not for production",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=True,  # enabled for demo
    )

    def __init__(self, extra_fixtures: dict[str, dict] | None = None) -> None:
        self._fixtures: dict[str, dict] = {**_DOMAIN_FIXTURES, **(extra_fixtures or {})}

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        domain = (
            value.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        )
        data = self._fixtures.get(domain, {})
        matched = bool(data)
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=domain,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details=data
            if matched
            else {
                "registrar": "Unknown",
                "domain_age_days": None,
                "nameservers": [],
                "ips": [],
                "hosting_provider": "Unknown",
                "tls_issuer": None,
                "note": "No fixture entry for this domain — add to _DOMAIN_FIXTURES",
            },
        )
```

### Step 2 — Register it in `__init__.py`

Edit `libs/trace_connectors/src/trace_connectors/__init__.py` — add the import:

```python
from trace_connectors.mock_domain import MockDomainConnector

__all__ = [
    ...,
    "MockDomainConnector",
]
```

### Step 3 — Wire it into the enrichment pipeline

Find where `InternalCCWConnector` is instantiated (search for `InternalCCWConnector()` in `apps/api/`) and add:

```python
from trace_connectors.mock_domain import MockDomainConnector

domain_connector = MockDomainConnector()
# Call domain_connector.lookup(IndicatorType.domain, domain_value)
# and store the result as an Observation with observation_type="domain_intel"
```

The Observation payload should include at minimum: `registrar`, `domain_age_days`, `nameservers`, `ips`, `hosting_provider`, `tls_issuer`. These values flow into `dom_snap` in `verification_notices.py:204` via `input_snapshot.domain`.

### Step 4 — Fix `domain_created_at` → human-readable `domain_age_days` in the record

In `apps/api/src/trace_api/routes/verification_notices.py` line 240:

```python
# BEFORE (line 240):
"domain_created_at": dom_snap.get("created_at"),

# AFTER:
"domain_age_days": dom_snap.get("domain_age_days"),
"domain_created_at": dom_snap.get("created_at"),
```

> This adds `domain_age_days` as a human-readable integer (number of days since registration) alongside the ISO timestamp — satisfying T03 field requirement.

### Acceptance test EN-01

```bash
# After seeding SYN-001 fixture:
curl -s http://localhost:8000/v1/indicators/<syn001-id> | python -m json.tool | grep -E "domain_age|hosting|registrar|tls"

# Expected output:
# "domain_age_days": 400,          (or current days since 2024-11-15)
# "hosting_ips": ["103.21.244.0"],
# "domain_created_at": "2024-11-15",
```

---

## P1-B · Enable / Mock Blacklist Feeds
**Requirement:** B(f) · Tests: TI-01  
**Problem:** `URLhausConnector` and `ThreatFoxConnector` have `enabled=False`. TI-01 requires all 5 blacklist states to be exercised with deterministic output.

### Step 1 — Create the mock blacklist feed connector

Create `libs/trace_connectors/src/trace_connectors/mock_blacklist.py`:

```python
"""Deterministic mock blacklist connector covering all 5 TI-01 states (B(f))."""

from __future__ import annotations

from trace_connectors.sdk import BaseConnector, ConnectorMetadata, ConnectorObservation
from trace_domain import AdmiraltyGrade, IndicatorType

# Map indicator value → (blacklist_state, details)
# These 5 entries exercise every required state for TI-01.
_FIXTURE_TABLE: dict[str, tuple[str, dict]] = {
    # 1. Confirmed blacklisted
    "pay-scam-confirmed.in": (
        "confirmed_blacklisted",
        {"source": "mock_ccw", "confidence": "high"},
    ),
    # 2. Reported (complaint filed, not yet confirmed)
    "pay-scam-reported.in": ("reported", {"source": "mock_ccw", "confidence": "medium"}),
    # 3. Suspected (intelligence signal, not formally listed)
    "pay-scam-suspected.in": ("suspected", {"source": "mock_urlhaus", "confidence": "low"}),
    # 4. Not found in any feed (looked up, clean)
    "legitimate-business.in": ("not_found", {"source": "mock_ccw", "confidence": "high"}),
    # 5. Unknown — feed did not respond or value not queryable
    "unresolvable-404-domain.in": ("unknown", {"source": "mock_ccw", "note": "feed timeout"}),
    # SYN-001 — job-offer scam, confirmed
    "syn001.example.in": (
        "confirmed_blacklisted",
        {"source": "internal_ccw", "confidence": "high"},
    ),
    # SYN-002 — previously reported
    "syn002-reported.example.in": ("reported", {"source": "internal_ccw", "confidence": "medium"}),
}


class MockBlacklistConnector(BaseConnector):
    """
    Offline mock returning all 5 blacklist states deterministically.
    Covers TI-01: Confirmed Blacklisted / Reported / Suspected / Not Found / Unknown.
    Replace with URLhausConnector + ThreatFoxConnector (enabled=True) for production.
    """

    metadata = ConnectorMetadata(
        name="mock_blacklist",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Offline fixture mock — not for production",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=True,
    )

    def __init__(self, extra_fixtures: dict[str, tuple[str, dict]] | None = None) -> None:
        self._table: dict[str, tuple[str, dict]] = {**_FIXTURE_TABLE, **(extra_fixtures or {})}

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        key = value.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        entry = self._table.get(key)
        if entry is None:
            state, details = (
                "not_found",
                {"source": "mock_blacklist", "note": "not in fixture table"},
            )
            matched = False
        else:
            state, details = entry
            matched = state in ("confirmed_blacklisted", "reported", "suspected")
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=key,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details={**details, "blacklist_state": state},
        )
```

### Step 2 — Register in `__init__.py`

```python
from trace_connectors.mock_blacklist import MockBlacklistConnector
```

### Step 3 — Fix `blacklist_source` in the consolidated record

In `apps/api/src/trace_api/routes/verification_notices.py` line 239:

```python
# BEFORE (line 239):
"blacklist_source": "internal_ccw" if ind.blacklist_status != "unknown" else None,

# AFTER — pull actual source from most recent blacklist observation:
_bl_obs = next(
    (o for o in observations if o.observation_type == "blacklist"),
    None,
)
_blacklist_source = (
    (_bl_obs.payload or {}).get("source") or "internal_ccw"
    if ind.blacklist_status not in ("unknown", None)
    else None
)

# Then in the return dict:
"blacklist_source": _blacklist_source,
```

Place the `_bl_obs` / `_blacklist_source` computation block just before the `return {}` statement (around line 226), after `observations` is already populated.

### Step 4 — Add the blacklist state to the Indicator row

When the mock connector returns a hit, write `ind.blacklist_status` using the `blacklist_state` from `details`. Mapping:

| `blacklist_state`       | `Indicator.blacklist_status` |
|-------------------------|------------------------------|
| `confirmed_blacklisted` | `blacklisted`                |
| `reported`              | `previously_reported`        |
| `suspected`             | `under_monitoring`           |
| `not_found`             | `new`                        |
| `unknown`               | `unknown` (leave as-is)      |

### Acceptance test TI-01

```bash
# Seed all 5 indicator values, run the enrichment pipeline, then check each:
for domain in pay-scam-confirmed.in pay-scam-reported.in pay-scam-suspected.in legitimate-business.in unresolvable-404-domain.in; do
    echo "=== $domain ===" && curl -s "http://localhost:8000/v1/indicators/lookup" \
      -d "{\"value\": \"$domain\"}" | python -m json.tool | grep -E "blacklist_status|blacklist_source"
done

# Expected — 5 distinct pairs, one per state:
# blacklist_status: "blacklisted"           blacklist_source: "mock_blacklist"
# blacklist_status: "previously_reported"   blacklist_source: "mock_blacklist"
# blacklist_status: "under_monitoring"      blacklist_source: "mock_blacklist"
# blacklist_status: "new"                   blacklist_source: null
# blacklist_status: "unknown"               blacklist_source: null
```

---

## P2-A · Fix 4 Gaps in Section C Consolidated Record
**Requirement:** §C · Tests: OUT-01, T03  
**File:** `apps/api/src/trace_api/routes/verification_notices.py`

All 4 fixes are in the single `get_consolidated_indicator_record` function (line 114).

### Fix 1 — `blacklist_source` tracks actual source (covered above in P1-B Step 3)

### Fix 2 — `fraud_type` as separate field from `website_type_ai`

Currently both use `cls_payload.get("primary_category")`. Add a dedicated `fraud_type_ai` field:

```python
# In the return dict, replace the two existing website_type lines with:
"website_type_ai": cls_payload.get("website_type") or cls_payload.get("primary_category"),
"fraud_type_ai": cls_payload.get("fraud_type") or cls_payload.get("primary_category"),
"website_type_verified": (
    latest_ass.fraud_category
    if latest_ass and latest_ass.verification_status == "confirmed"
    else None
),
```

> `website_type_ai` = what kind of site it is (e-commerce, investment, job portal).  
> `fraud_type_ai` = what fraud it facilitates (job offer fraud, investment fraud, impersonation).  
> These come from the classification agent output — ensure the agent returns both keys in its payload. If it currently only returns one, add a `fraud_type` key to the classification agent prompt template.

### Fix 3 — `payment_gateway` collapses to "Identified" / "Not Identified"

In the return dict, line 243:

```python
# BEFORE:
"payment_gateway": pay_snap.get("gateways", []),

# AFTER:
_gateways = pay_snap.get("gateways", [])
"payment_gateway": "Identified" if _gateways else "Not Identified",
"payment_gateway_names": _gateways,   # keep the list for internal use
```

Place `_gateways` computation before the `return {}` block.

### Fix 4 — `domain_age` as human-readable days (covered in P1-A Step 4)

The `domain_age_days` field added in P1-A Step 4 satisfies this. Additionally rename the response field:

```python
# Ensure the return dict has both:
"domain_age_days": dom_snap.get("domain_age_days"),        # integer: e.g. 400
"domain_created_at": dom_snap.get("created_at"),           # ISO date: e.g. "2024-11-15"
```

### Acceptance test OUT-01

```bash
# After seeding SYN-001 and running enrichment:
curl -s http://localhost:8000/v1/indicators/<syn001-id> | python -m json.tool

# Verify ALL of these 24 fields are present and correctly typed:
# complaint_ids, url, final_url, domain, website_type_ai, fraud_type_ai,
# blacklist_status, blacklist_source, domain_age_days, domain_created_at,
# hosting_ips, payment_modes, payment_gateway (string), anonymous_transfer,
# suspicious_payment_indicators, payment_red_flags, website_red_flags,
# payment_risk_percentage, red_flag_percentage, risk_level, ai_confidence,
# evidence_available, human_verification_status, reviewer_remarks,
# action_recommended, captured_at
```

---

## P2-B · Build SYN-001 / SYN-002 Synthetic Fixtures
**Tests:** T01–T05, E2E-01, E2E-02  
**File to create:** `apps/api/tests/fixtures/seed_syn.py`

### SYN-001 specification

| Field | Value |
|-------|-------|
| Complaint ID | `SYN-COMP-001` |
| URL | `https://syn001.example.in/jobs/apply` |
| Domain | `syn001.example.in` |
| Fraud category | `job_offer_fraud` |
| Payment mode | `upi` |
| UPI VPA | `pay.scam@ybl` |
| Verification status | `confirmed` |
| Risk score | ≥ 75 (Critical) |
| Captured at | `2027-01-01T10:00:00Z` (frozen) |
| Registry status | `previously_reported` |
| Flags triggered | `P01`, `P04`, `P09`, `W03`, `D01` |

### SYN-002 specification

| Field | Value |
|-------|-------|
| Complaint ID | `SYN-COMP-002` |
| URL | `https://syn002-reported.example.in/invest` |
| Domain | `syn002-reported.example.in` |
| Fraud category | `investment_fraud` |
| Payment mode | `bank_transfer` |
| Verification status | `pending` |
| Registry status | `previously_reported` |
| Shared with SYN-001 | Same `reported_id` prefix — required for T01 |
| Evidence | Unavailable (capture failure: `page_unavailable`) |

### Seed script

Create `apps/api/tests/fixtures/seed_syn.py`:

```python
"""
Seed SYN-001 and SYN-002 deterministic fixtures for acceptance tests.
Run once against a test database: python -m pytest apps/api/tests/fixtures/seed_syn.py
"""

import asyncio
from datetime import datetime, UTC
from uuid import uuid4

FROZEN_TS = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)

SYN_001 = {
    "external_ref": "SYN-COMP-001",
    "url": "https://syn001.example.in/jobs/apply",
    "domain": "syn001.example.in",
    "indicator_type": "url",
    "registry_status": "previously_reported",
    "blacklist_status": "blacklisted",
    "fraud_category": "job_offer_fraud",
    "payment_mode": "upi",
    "upi_vpa": "pay.scam@ybl",
    "verification_status": "confirmed",
    "risk_score": 82.0,
    "flags_triggered": ["P01", "P04", "P09", "W03", "D01"],
    "captured_at": FROZEN_TS.isoformat(),
}

SYN_002 = {
    "external_ref": "SYN-COMP-002",
    "url": "https://syn002-reported.example.in/invest",
    "domain": "syn002-reported.example.in",
    "indicator_type": "url",
    "registry_status": "previously_reported",
    "blacklist_status": "previously_reported",
    "fraud_category": "investment_fraud",
    "payment_mode": "bank_transfer",
    "verification_status": "pending",
    "risk_score": 0.0,
    "flags_triggered": [],
    "captured_at": None,  # evidence unavailable
    "capture_failure": "page_unavailable",
}

# Insert via your existing conftest fixtures or directly via SQLAlchemy.
# Minimum: create IngestBatch → Complaint → Indicator → Assessment → Verification (SYN-001 only)
# Use the conftest async_client + seed helpers already in apps/api/tests/conftest.py
```

### Shared `reported_id` for T01

T01 requires SYN-001 and SYN-002 to share the same `reported_id` (proving the registry correlation test). After seeding both, verify:

```bash
curl -s http://localhost:8000/v1/indicators/<syn001-id>/graph | python -m json.tool | grep syn002
# Expected: syn002-reported.example.in appears as a connected node
```

---

## P2-C · Run All Acceptance Tests and Record Evidence
**Tests:** UP-02, IN-02, GR-01, GR-02, CA-02, CA-03, EN-01, TI-01, PA-02, RS-02, NO-02, MO-01, MO-02, CF-01

Run each test group in this order. Record stdout+stderr for the submission. A test is only VERIFIED once you have observed output.

### Group 1 — Ingest tests

```bash
pytest apps/api/tests/ -k "ingest or upload" -v 2>&1 | tee results/UP-01-UP-02.txt
# UP-01: both formats produce same complaint IDs
# UP-02: malformed row appears in rejection_report; re-upload produces 0 new accepted rows
```

### Group 2 — Extraction tests

```bash
pytest apps/api/tests/ -k "extraction or indicator or ner" -v 2>&1 | tee results/IN-01-IN-02.txt
# IN-02: victim mention_role stays "victim"; not promoted to suspect
```

### Group 3 — Graph / correlation tests

```bash
pytest apps/api/tests/ -k "graph or registry or correlation" -v 2>&1 | tee results/GR-01-GR-02.txt
# GR-01: seed 6 registry statuses, verify each returns a distinct status code
# GR-02: load infra graph, verify shared-hosting-only edge has strength="weak"
```

### Group 4 — Capture tests

```bash
pytest apps/api/tests/ -k "capture or evidence" -v 2>&1 | tee results/CA-01-CA-03.txt
# CA-02: exercise all 10 failure codes (page_unavailable, login_required, etc.)
# CA-03: unauthorized user gets 403 on GET /v1/documents/<id>
```

### Group 5 — Domain intel + blacklist

```bash
pytest apps/api/tests/ -k "domain or blacklist or threat_intel" -v 2>&1 | tee results/EN-01-TI-01.txt
# EN-01: mock domain connector returns fixture data for syn001.example.in
# TI-01: all 5 blacklist states exercised (see P1-B acceptance test above)
```

### Group 6 — Payment scoring

```bash
pytest apps/api/tests/ -k "payment or scoring" -v 2>&1 | tee results/PA-01-PA-02.txt
# PA-02: set P01 weight=3, P02 weight=2 in ruleset; trigger only P01
#        verify payment_risk_percentage = 60.0 (3/5 of max weight)
```

### Group 7 — Classification

```bash
pytest apps/api/tests/ -k "classification or fraud_type" -v 2>&1 | tee results/RS-01-RS-02.txt
# RS-02: job-fraud fixture → "job_offer_fraud"; legitimate fixture → "benign"; ambiguous → "undetermined"
```

### Group 8 — Verification

```bash
pytest apps/api/tests/ -k "verification" -v 2>&1 | tee results/RV-01.txt
# Exercise all 5 decisions: confirmed, rejected, modified, deferred, benign_false_positive
# Verify unauthorized user gets 403 on POST /v1/verifications
```

### Group 9 — Notices

```bash
pytest apps/api/tests/ -k "notice or document" -v 2>&1 | tee results/NO-01-NO-02.txt
# NO-01: generate DOCX+PDF for SYN-001; verify file opens and contains SYN-COMP-001
# NO-02: pending/rejected/benign/no-evidence each return 422 or 409 (not 200)
# T04: self-approve attempt (drafter=approver) must return 403
```

### Group 10 — Monitoring

```bash
pytest apps/worker-core/tests/ -k "monitoring or diff" -v 2>&1 | tee results/MO-01-MO-02.txt
# See P3 below for setup
```

### Group 11 — Config RBAC

```bash
pytest apps/api/tests/ -k "config or rbac" -v 2>&1 | tee results/CF-01.txt
# CF-01: authorized admin POST /v1/config/rulesets/publish → 201
#        unauthorized user same call → 403
```

### End-to-end

```bash
pytest apps/api/tests/ -k "e2e" -v 2>&1 | tee results/E2E-01-E2E-02.txt
# E2E-01: ingest → extraction → capture → score → verify → notice for SYN-001
# E2E-02: ingest → capture failure (page_unavailable) → verify notice is blocked
```

---

## P3 · MO-01: 11 Independent Monitoring Pairs
**Requirement:** B(p) · Tests: MO-01, MO-02  
**File:** `apps/worker-core/src/trace_worker_core/monitoring/diff.py`  
**Existing model:** `MonitorSnapshot` already has all 11 dimensions (line 39–60)

### Create the fixture script

Create `apps/worker-core/tests/fixtures/mon_pairs.py`:

```python
"""
11 before/after MonitorSnapshot pairs for MO-01.
Each pair changes exactly one dimension; all others are frozen.
"""

from datetime import datetime, UTC
from trace_worker_core.monitoring.diff import MonitorSnapshot

FROZEN_T0 = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)
FROZEN_T1 = datetime(2027, 1, 1, 16, 0, 0, tzinfo=UTC)

BASE = dict(
    indicator_id="syn001",
    domain="syn001.example.in",
    ips=["103.21.244.0"],
    dns_records={"A": ["103.21.244.0"], "MX": ["mail.syn001.example.in"]},
    hosting_provider="Cloudflare Inc.",
    registrar="BigRock Solutions Pvt Ltd",
    tls_fingerprint="abc123",
    content_sha256="deadbeef",
    payment_gateways=["razorpay"],
    payment_ids=["pay.scam@ybl"],
    related_domains=["syn001-mirror.in"],
    blacklist_status="blacklisted",
    http_status=200,
    available=True,
    favicon_mmh3=42,
)


def snap(t: datetime, **overrides) -> MonitorSnapshot:
    return MonitorSnapshot(captured_at=t, **{**BASE, **overrides})


PAIRS = [
    # (dimension_name, before, after, should_alert)
    ("ip_change", snap(FROZEN_T0), snap(FROZEN_T1, ips=["1.2.3.4"]), True),
    ("dns_change", snap(FROZEN_T0), snap(FROZEN_T1, dns_records={"A": ["1.2.3.4"]}), True),
    ("hosting_change", snap(FROZEN_T0), snap(FROZEN_T1, hosting_provider="New Host Ltd"), True),
    ("registrar_change", snap(FROZEN_T0), snap(FROZEN_T1, registrar="GoDaddy LLC"), True),
    ("cert_change", snap(FROZEN_T0), snap(FROZEN_T1, tls_fingerprint="newfingerprint"), True),
    ("content_change", snap(FROZEN_T0), snap(FROZEN_T1, content_sha256="cafebabe"), True),
    ("gateway_change", snap(FROZEN_T0), snap(FROZEN_T1, payment_gateways=["payu"]), True),
    ("payment_id_change", snap(FROZEN_T0), snap(FROZEN_T1, payment_ids=["newupi@okicici"]), True),
    ("domain_change", snap(FROZEN_T0), snap(FROZEN_T1, related_domains=["new-mirror.in"]), True),
    ("blacklist_change", snap(FROZEN_T0), snap(FROZEN_T1, blacklist_status="not_found"), True),
    ("availability", snap(FROZEN_T0), snap(FROZEN_T1, available=False, http_status=None), True),
    # Negative case — no dimension changed, no alert expected
    ("no_change", snap(FROZEN_T0), snap(FROZEN_T1), False),
]
```

### Add the parametrized test

Add to `apps/worker-core/tests/test_phase6_temporal_e2e.py` (or new file `test_mon_pairs.py`):

```python
import pytest
from tests.fixtures.mon_pairs import PAIRS
from trace_worker_core.monitoring.diff import compute_monitor_diff


@pytest.mark.parametrize("dimension,before,after,expect_alert", PAIRS)
def test_monitoring_dimension(dimension, before, after, expect_alert):
    result = compute_monitor_diff(before, after)
    changes = result.get("changes", [])
    has_alert = len(changes) > 0
    assert has_alert == expect_alert, (
        f"[{dimension}] expected alert={expect_alert} but got changes={changes}"
    )
```

### Run

```bash
pytest apps/worker-core/tests/test_mon_pairs.py -v 2>&1 | tee results/MO-01.txt
# Expected: 11/12 PASSED with alert, 1/12 (no_change) PASSED without alert
```

### MO-02 — Export check

```bash
# After seeding alerts in the DB:
curl -s "http://localhost:8000/v1/alerts/export?format=csv"  -o results/MO-02-alerts.csv
curl -s "http://localhost:8000/v1/alerts/export?format=xlsx" -o results/MO-02-alerts.xlsx
# Verify both files open and contain the monitoring alert rows
```

---

## Completion Checklist

| Item | File(s) Changed | Done? |
|------|----------------|-------|
| P1-A: Mock WHOIS connector | `trace_connectors/mock_domain.py`, `__init__.py` | ☐ |
| P1-A: `domain_age_days` field in record | `verification_notices.py:240` | ☐ |
| P1-B: Mock blacklist connector | `trace_connectors/mock_blacklist.py`, `__init__.py` | ☐ |
| P1-B: `blacklist_source` from observation | `verification_notices.py:239` | ☐ |
| P2-A: `fraud_type_ai` as separate field | `verification_notices.py:234` | ☐ |
| P2-A: `payment_gateway` → "Identified / Not Identified" | `verification_notices.py:243` | ☐ |
| P2-B: SYN-001/SYN-002 fixture seed script | `tests/fixtures/seed_syn.py` | ☐ |
| P2-C: Run all 11 test groups, record output | `results/*.txt` | ☐ |
| P3: MO-01 11-pair fixture + test | `tests/fixtures/mon_pairs.py`, `test_mon_pairs.py` | ☐ |
| P3: MO-02 export check | `results/MO-02-alerts.csv/.xlsx` | ☐ |

---

## Implementation Order

```
Day 1:  P1-A (mock_domain.py) → wire into enrichment → test EN-01
        P1-B (mock_blacklist.py) → wire into enrichment → test TI-01

Day 2:  P2-A (4 record fixes in verification_notices.py) → test OUT-01
        P2-B (seed_syn.py) → seed both fixtures → verify T01–T05

Day 3:  P2-C (run all 11 test groups, capture output)
        P3 (mon_pairs.py + test → MO-01/MO-02)
```

> Every test result file must be committed to `results/` before the submission deadline.  
> No test may be declared VERIFIED without an observed stdout capture in that file.
