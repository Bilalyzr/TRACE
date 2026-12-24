"""Per-agent kill switch backed by Valkey (Redis protocol) and/or config_version (AGT-4)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Protocol

import redis.asyncio as aioredis

logger = logging.getLogger(__name__)


class AgentKilledError(RuntimeError):
    """Raised when an agent is disabled via kill switch."""


class KillSwitchProtocol(Protocol):
    async def is_enabled(self, agent_name: str) -> bool: ...


class InMemoryKillSwitch:
    """In-memory kill switch for tests and offline evaluation."""

    def __init__(self, disabled_agents: set[str] | None = None) -> None:
        self.disabled_agents: set[str] = set(disabled_agents or set())

    def disable(self, agent_name: str) -> None:
        self.disabled_agents.add(agent_name)

    def enable(self, agent_name: str) -> None:
        self.disabled_agents.discard(agent_name)

    async def is_enabled(self, agent_name: str) -> bool:
        return agent_name not in self.disabled_agents


class ValkeyKillSwitch:
    """Valkey-backed per-agent kill switch (`trace:kill_switch:{agent_name}`)."""

    def __init__(
        self,
        valkey_url: str,
        *,
        db_fallback: Callable[[str], Awaitable[bool]] | None = None,
    ) -> None:
        self._valkey_url = valkey_url
        self._db_fallback = db_fallback

    async def is_enabled(self, agent_name: str) -> bool:
        key = f"trace:kill_switch:{agent_name}"
        try:
            client = aioredis.from_url(self._valkey_url, decode_responses=True, socket_timeout=1.5)
            try:
                val = await client.get(key)
                if val is not None:
                    return str(val).lower() not in ("0", "false", "killed", "disabled")
            finally:
                await client.aclose()
        except Exception as exc:
            logger.debug("Valkey kill-switch lookup fallback for %s: %s", agent_name, exc)

        if self._db_fallback is not None:
            return await self._db_fallback(agent_name)
        logger.error(
            "Valkey kill-switch unavailable for %s and no DB fallback; failing closed",
            agent_name,
        )
        return False

    async def set_enabled(self, agent_name: str, enabled: bool) -> None:
        key = f"trace:kill_switch:{agent_name}"
        client = aioredis.from_url(self._valkey_url, decode_responses=True, socket_timeout=1.5)
        try:
            await client.set(key, "true" if enabled else "false")
        finally:
            await client.aclose()
