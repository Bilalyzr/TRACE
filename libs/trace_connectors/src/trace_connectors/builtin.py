"""Built-in TI connectors (Internal CCW enabled; external feeds disabled by default)."""

from __future__ import annotations

import os
from collections.abc import Iterable

import httpx

from trace_connectors.sdk import BaseConnector, ConnectorMetadata, ConnectorObservation
from trace_domain import AdmiraltyGrade, IndicatorType


class InternalCCWConnector(BaseConnector):
    """First-class internal Tamil Nadu CCW intelligence registry lookup (enabled=True)."""

    metadata = ConnectorMetadata(
        name="internal_ccw",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Internal TN Cyber Crime Wing Intelligence DB",
        admiralty_grade=AdmiraltyGrade.A2,
        enabled=True,
    )

    def __init__(self, known_bad: Iterable[str] | None = None) -> None:
        self._known_bad = {v.strip().lower() for v in (known_bad or ())}

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        norm = value.strip().lower()
        matched = norm in self._known_bad
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=norm,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details={"source": "ccw_internal", "hit": matched},
        )


class URLhausConnector(BaseConnector):
    metadata = ConnectorMetadata(
        name="abusech_urlhaus",
        connector_type="lookup",
        refresh_schedule="0 */2 * * *",
        licence_note="abuse.ch URLhaus CC0",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=False,
    )

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        url = os.environ.get("TRACE_URLHAUS_API", "https://urlhaus-api.abuse.ch/v1/host/")
        matched = False
        payload: dict[str, object] = {}
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.post(url, data={"host": value})
                if r.status_code == 200:
                    payload = r.json()
                    matched = payload.get("query_status") == "ok"
        except httpx.HTTPError as exc:
            payload = {"error": str(exc)}
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=value,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details=payload,
        )


class ThreatFoxConnector(BaseConnector):
    metadata = ConnectorMetadata(
        name="abusech_threatfox",
        connector_type="lookup",
        refresh_schedule="0 */4 * * *",
        licence_note="abuse.ch ThreatFox CC0",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=False,
    )

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        url = os.environ.get("TRACE_THREATFOX_API", "https://threatfox-api.abuse.ch/api/v1/")
        matched = False
        payload: dict[str, object] = {}
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.post(url, json={"query": "search_ioc", "search_term": value})
                if r.status_code == 200:
                    payload = r.json()
                    matched = payload.get("query_status") == "ok" and bool(payload.get("data"))
        except httpx.HTTPError as exc:
            payload = {"error": str(exc)}
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=value,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details=payload,
        )


class OpenPhishConnector(BaseConnector):
    metadata = ConnectorMetadata(
        name="openphish_community",
        connector_type="feed",
        refresh_schedule="0 */6 * * *",
        licence_note="OpenPhish Community Feed (non-commercial research)",
        admiralty_grade=AdmiraltyGrade.C3,
        enabled=False,
    )

    def __init__(self, feed_urls: Iterable[str] | None = None) -> None:
        self._feed_urls = {u.strip().lower() for u in (feed_urls or ())}

    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        norm = value.strip().lower()
        matched = any(norm in u for u in self._feed_urls)
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=norm,
            matched=matched,
            admiralty_grade=self.metadata.admiralty_grade,
            details={"feed_size": len(self._feed_urls)},
        )


class _StubDisabledConnector(BaseConnector):
    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation:
        return ConnectorObservation(
            source_name=self.metadata.name,
            indicator_type=indicator_type,
            indicator_value=value,
            matched=False,
            admiralty_grade=self.metadata.admiralty_grade,
            details={"stub": True, "reason": "Connector disabled until API key/licence configured"},
        )


class PhishTankStubConnector(_StubDisabledConnector):
    metadata = ConnectorMetadata(
        name="phishtank",
        connector_type="feed",
        refresh_schedule="0 */6 * * *",
        licence_note="PhishTank API key required",
        admiralty_grade=AdmiraltyGrade.C2,
        enabled=False,
    )


class SpamhausStubConnector(_StubDisabledConnector):
    metadata = ConnectorMetadata(
        name="spamhaus_dbl",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Spamhaus Datafeed commercial/govt licence required",
        admiralty_grade=AdmiraltyGrade.A2,
        enabled=False,
    )


class WebRiskStubConnector(_StubDisabledConnector):
    metadata = ConnectorMetadata(
        name="google_webrisk",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Google Cloud Web Risk API key required",
        admiralty_grade=AdmiraltyGrade.A1,
        enabled=False,
    )


class PassiveDNSStubConnector(_StubDisabledConnector):
    metadata = ConnectorMetadata(
        name="passive_dns",
        connector_type="lookup",
        refresh_schedule="realtime",
        licence_note="Passive DNS partner API licence required",
        admiralty_grade=AdmiraltyGrade.B2,
        enabled=False,
    )
