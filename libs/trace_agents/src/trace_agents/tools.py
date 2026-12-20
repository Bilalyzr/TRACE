"""Typed Pydantic v2 AgentTool definitions and pre-invocation OPA guard."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import BaseModel


class ToolDeniedError(PermissionError):
    """Raised when policies/agent_tools.rego denies a tool call."""


@dataclass(frozen=True)
class AgentTool[InputT: BaseModel, OutputT: BaseModel]:
    """Strongly typed agent tool with Pydantic v2 input/output validation."""

    name: str
    description: str
    input_schema: type[InputT]
    output_schema: type[OutputT]
    handler: Callable[[InputT], Awaitable[OutputT]]

    async def invoke(self, raw_args: dict[str, Any]) -> OutputT:
        parsed_in = self.input_schema.model_validate(raw_args)
        result = await self.handler(parsed_in)
        return self.output_schema.model_validate(result)


class OPAToolGuard:
    """Fail-closed OPA check against policies/agent_tools.rego before every tool call."""

    def __init__(self, opa_url: str = "http://opa:8181/v1/data/trace/agents/allow_tool") -> None:
        self._opa_url = opa_url

    async def is_allowed(
        self,
        *,
        agent_name: str,
        tool_name: str,
        zone: str = "core",
    ) -> bool:
        payload = {
            "input": {
                "zone": zone,
                "agent_name": agent_name,
                "tool_name": tool_name,
            }
        }
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.post(self._opa_url, json=payload)
                resp.raise_for_status()
                return bool(resp.json().get("result") is True)
        except httpx.HTTPError:
            return False

    async def ensure_allowed(
        self,
        *,
        agent_name: str,
        tool_name: str,
        zone: str = "core",
    ) -> None:
        if not await self.is_allowed(agent_name=agent_name, tool_name=tool_name, zone=zone):
            raise ToolDeniedError(
                f"OPA agent_tools policy denied tool '{tool_name}' for agent '{agent_name}'"
            )
