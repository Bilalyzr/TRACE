"""Monitoring Change-Triage Agent (PRD Sec 5, MON-3).

Advisory-only LLM triage: rule-mandated alerts ALWAYS fire regardless of LLM output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from trace_agents.kill_switch import InMemoryKillSwitch, KillSwitchProtocol
from trace_agents.llm_client import LLMClientProtocol
from trace_agents.prompt_registry import PromptRegistry
from trace_agents.runtime import AgentResult, AgentRunConfig, AgentRuntime
from trace_agents.telemetry import TraceLogger
from trace_agents.tools import OPAToolGuard


class ChangeTriageOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: Literal["low", "medium", "high", "critical"]
    summary: str = Field(min_length=1)
    recommended_action: str = Field(min_length=1)


class ChangeTriageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator_id: str
    canonical_value: str
    diff: dict[str, Any]
    observation_history: list[dict[str, Any]] = Field(default_factory=list)
    rule_mandated_alerts: list[dict[str, Any]] = Field(default_factory=list)


@dataclass(frozen=True)
class ChangeTriageResult:
    advisory: ChangeTriageOutput | None
    mandated_alerts: tuple[dict[str, Any], ...]
    agent_result: AgentResult[ChangeTriageOutput] | None


class ChangeTriageAgent:
    """Ranks monitoring diffs advisories while guaranteeing rule-mandated alerts always fire."""

    AGENT_NAME = "change_triage_agent"

    def __init__(
        self,
        *,
        llm_client: LLMClientProtocol | None = None,
        opa_guard: OPAToolGuard | None = None,
        kill_switch: KillSwitchProtocol | None = None,
        trace_logger: TraceLogger | None = None,
        prompt_registry: PromptRegistry | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.opa_guard = opa_guard
        self.kill_switch = kill_switch or InMemoryKillSwitch()
        self.trace_logger = trace_logger
        self.prompts = prompt_registry or PromptRegistry()

    async def triage(self, inp: ChangeTriageInput) -> ChangeTriageResult:
        """Produce advisory triage summary while preserving all deterministic mandated alerts."""
        mandated = tuple(inp.rule_mandated_alerts)
        if self.llm_client is None:
            return ChangeTriageResult(advisory=None, mandated_alerts=mandated, agent_result=None)

        runtime = AgentRuntime(
            llm_client=self.llm_client,
            opa_guard=self.opa_guard,
            kill_switch=self.kill_switch,
            trace_logger=self.trace_logger,
        )
        prompt = self.prompts.load("change_triage", "v1")
        cfg = AgentRunConfig(
            agent_name=self.AGENT_NAME,
            prompt_version=prompt.version,
            prompt_hash=prompt.prompt_hash,
            max_steps=2,
            timeout_seconds=20.0,
            zone="core",
        )
        res = await runtime.run_structured(
            config=cfg,
            system_prompt=prompt.template_text,
            user_prompt=json.dumps(inp.model_dump(mode="json"), ensure_ascii=False),
            output_schema=ChangeTriageOutput,
        )
        return ChangeTriageResult(advisory=res.output, mandated_alerts=mandated, agent_result=res)
