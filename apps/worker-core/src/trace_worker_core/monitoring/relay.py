"""Pluggable Email/SMS/Webhook alert relay adapter, disabled by default (MON-4)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

import httpx


@dataclass(frozen=True)
class AlertRelayDelivery:
    enabled: bool
    delivered: bool
    channel: str
    detail: str


class AlertRelayProtocol(Protocol):
    async def send_alert(
        self, *, severity: str, title: str, indicator_id: str, summary: str
    ) -> AlertRelayDelivery: ...


class DisabledAlertRelay:
    """Default no-op relay when TRACE_ALERT_RELAY_ENABLED is not enabled (MON-4)."""

    async def send_alert(
        self, *, severity: str, title: str, indicator_id: str, summary: str
    ) -> AlertRelayDelivery:
        return AlertRelayDelivery(
            enabled=False,
            delivered=False,
            channel="disabled",
            detail="Relay disabled by configuration; in-app alert recorded only.",
        )


class WebhookAlertRelay:
    """Optional approved Email/SMS relay gateway (enabled via TRACE_ALERT_RELAY_ENABLED=1)."""

    def __init__(self, relay_url: str, *, channel: str = "email_sms_relay") -> None:
        self.relay_url = relay_url
        self.channel = channel

    async def send_alert(
        self, *, severity: str, title: str, indicator_id: str, summary: str
    ) -> AlertRelayDelivery:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.post(
                    self.relay_url,
                    json={
                        "severity": severity,
                        "title": title,
                        "indicator_id": indicator_id,
                        "summary": summary,
                    },
                )
                return AlertRelayDelivery(
                    enabled=True,
                    delivered=(200 <= r.status_code < 300),
                    channel=self.channel,
                    detail=f"HTTP {r.status_code}",
                )
        except httpx.HTTPError as exc:
            return AlertRelayDelivery(
                enabled=True,
                delivered=False,
                channel=self.channel,
                detail=str(exc),
            )


def build_alert_relay_from_env() -> AlertRelayProtocol:
    """Return disabled relay by default unless explicitly configured."""
    enabled = os.environ.get("TRACE_ALERT_RELAY_ENABLED", "0") == "1"
    url = os.environ.get("TRACE_ALERT_RELAY_URL", "").strip()
    if enabled and url:
        return WebhookAlertRelay(url)
    return DisabledAlertRelay()
