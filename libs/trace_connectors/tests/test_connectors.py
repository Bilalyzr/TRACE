"""Unit tests for TI Connector Plug-in SDK and entry_points discovery (TI-1, TI-5, TI-6)."""

from __future__ import annotations

import pytest

from trace_connectors import InternalCCWConnector, discover_connectors
from trace_domain import IndicatorType


@pytest.mark.asyncio
async def test_connector_discovery_defaults_and_ti5_invariant() -> None:
    connectors = discover_connectors()
    expected_names = {
        "internal_ccw",
        "abusech_urlhaus",
        "abusech_threatfox",
        "openphish_community",
        "phishtank",
        "spamhaus_dbl",
        "google_webrisk",
        "passive_dns",
    }
    assert expected_names.issubset(set(connectors.keys()))

    # TI-1: Internal CCW enabled by default; all external TI feeds disabled by default
    assert connectors["internal_ccw"].is_enabled() is True
    for ext_name in expected_names - {"internal_ccw"}:
        conn = connectors[ext_name]
        assert conn.metadata.enabled is False
        assert conn.is_enabled() is False
        assert conn.is_enabled({ext_name: True}) is True
        assert conn.metadata.licence_note

    # Mock connectors MUST be disabled by default in production discovery
    for mock_name in ("mock_domain_intel", "mock_blacklist"):
        if mock_name in connectors:
            assert connectors[mock_name].metadata.enabled is False
            assert connectors[mock_name].is_enabled() is False

    # TI-5: Blacklist/connector hits NEVER auto-confirm fraud
    ccw_miss = await connectors["internal_ccw"].lookup(
        IndicatorType.DOMAIN, "unlisted.example.invalid"
    )
    assert ccw_miss.matched is False
    assert ccw_miss.auto_confirmed is False

    ccw_seeded = InternalCCWConnector(known_bad=["known-scam.example.invalid"])
    ccw_hit = await ccw_seeded.lookup(IndicatorType.DOMAIN, "known-scam.example.invalid")
    assert ccw_hit.matched is True
    assert ccw_hit.auto_confirmed is False

    stub_hit = await connectors["phishtank"].lookup(
        IndicatorType.DOMAIN, "known-scam.example.invalid"
    )
    assert stub_hit.matched is False
    assert stub_hit.auto_confirmed is False
    assert stub_hit.details.get("stub") is True
