"""Full LLM trace telemetry logging to audit_event and self-hosted Langfuse (AGT-3)."""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field


class ToolCallTrace(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str
    allowed_by_opa: bool
    latency_ms: float = 0.0
    error: str | None = None


class AgentTraceEvent(BaseModel):
    """Structured telemetry emitted on every agent execution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trace_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_name: str
    prompt_version: str
    prompt_hash: str
    model_version: str
    model_hash: str
    tokens_in: int = 0
    tokens_out: int = 0
    latency_ms: float = 0.0
    tool_calls: tuple[ToolCallTrace, ...] = ()
    repair_attempted: bool = False
    routed_to_human: bool = False
    status: str = "completed"
    error: str | None = None
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))


class LangfuseClient:
    """Lightweight self-hosted Langfuse ingestion client (fail-safe non-blocking)."""

    def __init__(
        self,
        *,
        base_url: str = "http://langfuse:3000",
        public_key: str = "",
        secret_key: str = "",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.public_key = public_key
        self.secret_key = secret_key

    @property
    def enabled(self) -> bool:
        return bool(self.public_key and self.secret_key and self.base_url)

    async def emit_trace(self, event: AgentTraceEvent) -> bool:
        if not self.enabled:
            return False
        token = base64.b64encode(f"{self.public_key}:{self.secret_key}".encode()).decode("ascii")
        batch_payload: dict[str, Any] = {
            "batch": [
                {
                    "id": str(uuid4()),
                    "type": "trace-create",
                    "timestamp": event.ts.isoformat(),
                    "body": {
                        "id": event.trace_id,
                        "name": event.agent_name,
                        "metadata": {
                            "prompt_version": event.prompt_version,
                            "prompt_hash": event.prompt_hash,
                            "model_version": event.model_version,
                            "model_hash": event.model_hash,
                            "repair_attempted": event.repair_attempted,
                            "routed_to_human": event.routed_to_human,
                            "status": event.status,
                            "tool_calls": [tc.model_dump() for tc in event.tool_calls],
                        },
                    },
                },
                {
                    "id": str(uuid4()),
                    "type": "generation-create",
                    "timestamp": event.ts.isoformat(),
                    "body": {
                        "id": str(uuid4()),
                        "traceId": event.trace_id,
                        "name": f"{event.agent_name}:generation",
                        "model": event.model_version,
                        "usage": {
                            "input": event.tokens_in,
                            "output": event.tokens_out,
                            "total": event.tokens_in + event.tokens_out,
                        },
                    },
                },
            ]
        }
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.post(
                    f"{self.base_url}/api/public/ingestion",
                    headers={"Authorization": f"Basic {token}"},
                    json=batch_payload,
                )
                return resp.status_code in (200, 201, 207)
        except httpx.HTTPError:
            return False


class TraceLogger:
    """Composite trace sink writing to audit_event callback and Langfuse."""

    def __init__(
        self,
        *,
        audit_callback: Callable[[AgentTraceEvent], Awaitable[None]] | None = None,
        langfuse: LangfuseClient | None = None,
    ) -> None:
        self._audit_callback = audit_callback
        self._langfuse = langfuse

    async def record(self, event: AgentTraceEvent) -> None:
        if self._audit_callback is not None:
            await self._audit_callback(event)
        if self._langfuse is not None:
            await self._langfuse.emit_trace(event)
