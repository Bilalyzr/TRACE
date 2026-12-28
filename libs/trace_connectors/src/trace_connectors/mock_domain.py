"""Deterministic mock domain-intelligence connector for offline demo (EN-01, B(e))."""

from __future__ import annotations

import os
from datetime import date
from typing import Any

from trace_connectors.sdk import BaseConnector, ConnectorMetadata, ConnectorObservation
from trace_domain import AdmiraltyGrade, IndicatorType

FROZEN_AS_OF = date(2027, 1, 1)

# Fixture table — deterministic domain metadata for offline EN-01 / T03 verification
_DOMAIN_FIXTURES: dict[str, dict[str, Any]] = {
    "trace-fixture.test": {
        "registrar": "Fixture Registrar Pvt Ltd",
        "registrar_abuse_email": None,
        "created_at": "2026-12-02T10:00:00Z",
        "expires_at": None,
        "domain_age_days": (FROZEN_AS_OF - date(2026, 12, 2)).days,
        "nameservers": ["ns1.trace-fixture.test", "ns2.trace-fixture.test"],
        "mx_records": [],
        "ips": ["192.0.2.10"],
        "hosting_provider": "Fixture Host",
        "hosting_asn": "AS64512",
        "tls_issuer": None,
        "tls_valid_until": None,
        "country": "IN",
    },
    "trace-unavailable.test": {
        "registrar": None,
        "registrar_abuse_email": None,
        "created_at": None,
        "expires_at": None,
        "domain_age_days": None,
        "nameservers": [],
        "mx_records": [],
        "ips": [],
        "hosting_provider": None,
        "hosting_asn": None,
        "tls_issuer": None,
        "tls_valid_until": None,
        "country": None,
    },
    "syn001.example.in": {
        "registrar": "BigRock Solutions Pvt Ltd",
        "registrar_abuse_email": "abuse@bigrock.in",
        "created_at": "2024-11-15",
        "expires_at": "2025-11-15",
        "domain_age_days": (FROZEN_AS_OF - date(2024, 11, 15)).days,
        "nameservers": ["ns1.bigrock.in", "ns2.bigrock.in"],
        "mx_records": ["mail.syn001.example.in"],
        "ips": ["103.21.244.0"],
        "hosting_provider": "Cloudflare Inc.",
        "hosting_asn": "AS13335",
        "tls_issuer": "Let's Encrypt Authority X3",
        "tls_valid_until": "2025-05-01",
        "country": "IN",
    },
    "syn002-reported.example.in": {
        "registrar": "GoDaddy LLC",
        "registrar_abuse_email": "abuse@godaddy.com",
        "created_at": "2024-08-01",
        "expires_at": "2025-08-01",
        "domain_age_days": (FROZEN_AS_OF - date(2024, 8, 1)).days,
        "nameservers": ["ns73.domaincontrol.com", "ns74.domaincontrol.com"],
        "mx_records": ["aspmx.l.google.com", "alt1.aspmx.l.google.com"],
        "ips": ["34.102.136.180"],
        "hosting_provider": "Google LLC",
        "hosting_asn": "AS15169",
        "tls_issuer": "DigiCert Inc",
        "tls_valid_until": "2025-04-30",
        "country": "IN",
    },
}


class MockDomainConnector(BaseConnector):
    """Offline mock for WHOIS + DNS + ASN + SSL domain intelligence (EN-01)."""

    metadata = ConnectorMetadata(
        name="mock_domain_intel",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Offline fixture mock — not for production",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=False,
    )

    def is_enabled(self, enabled_overrides: dict[str, bool] | None = None) -> bool:
        if enabled_overrides and self.metadata.name in enabled_overrides:
            return enabled_overrides[self.metadata.name]
        return os.environ.get("TRACE_ENABLE_MOCK_CONNECTORS") == "1"

    def __init__(self, extra_fixtures: dict[str, dict[str, Any]] | None = None) -> None:
        self._fixtures: dict[str, dict[str, Any]] = {**_DOMAIN_FIXTURES, **(extra_fixtures or {})}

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
                "mx_records": [],
                "ips": [],
                "hosting_provider": "Unknown",
                "tls_issuer": None,
                "note": "No fixture entry for this domain — add to _DOMAIN_FIXTURES",
            },
        )
