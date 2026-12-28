"""Deterministic mock blacklist connector covering all 5 TI-01 states (B(f))."""

from __future__ import annotations

import os
from typing import Any

from trace_connectors.sdk import BaseConnector, ConnectorMetadata, ConnectorObservation
from trace_domain import AdmiraltyGrade, IndicatorType

# Map indicator value -> (blacklist_state, details) covering all 5 TI-01 states
_FIXTURE_TABLE: dict[str, tuple[str, dict[str, Any]]] = {
    "pay-scam-confirmed.in": (
        "confirmed_blacklisted",
        {"source": "mock_ccw", "confidence": "high"},
    ),
    "pay-scam-reported.in": (
        "reported",
        {"source": "mock_ccw", "confidence": "medium"},
    ),
    "pay-scam-suspected.in": (
        "suspected",
        {"source": "mock_urlhaus", "confidence": "low"},
    ),
    "legitimate-business.in": (
        "not_found",
        {"source": "mock_ccw", "confidence": "high"},
    ),
    "unresolvable-404-domain.in": (
        "unknown",
        {"source": "mock_ccw", "note": "feed timeout"},
    ),
    "syn001.example.in": (
        "confirmed_blacklisted",
        {"source": "internal_ccw", "confidence": "high"},
    ),
    "syn002-reported.example.in": (
        "reported",
        {"source": "internal_ccw", "confidence": "medium"},
    ),
    "trace-fixture.test": (
        "not_found",
        {"source": "Fixture intelligence feed", "confidence": "high"},
    ),
    "trace-unavailable.test": (
        "reported",
        {"source": "Fixture intelligence feed", "confidence": "medium"},
    ),
}


class MockBlacklistConnector(BaseConnector):
    """Offline mock returning all 5 TI-01 blacklist states deterministically."""

    metadata = ConnectorMetadata(
        name="mock_blacklist",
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

    def __init__(self, extra_fixtures: dict[str, tuple[str, dict[str, Any]]] | None = None) -> None:
        self._table: dict[str, tuple[str, dict[str, Any]]] = {
            **_FIXTURE_TABLE,
            **(extra_fixtures or {}),
        }

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        key = value.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        entry = self._table.get(key)
        if entry is None:
            state = "not_found"
            details: dict[str, Any] = {
                "source": "mock_blacklist",
                "note": "not in fixture table",
            }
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
