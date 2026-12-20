"""Correlation Analyst Agent proposing weak-link hypotheses for analyst approval (INF-5)."""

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
from trace_agents.tools import AgentTool, OPAToolGuard


class WeakEdgeHypothesis(BaseModel):
    """Single weak-edge hypothesis strictly constrained to type='weak' (INF-5)."""

    model_config = ConfigDict(extra="forbid")

    src_indicator_id: str = Field(min_length=1)
    dst_indicator_id: str = Field(min_length=1)
    edge_hypothesis: str = Field(min_length=1)
    type: Literal["weak"] = "weak"
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1)
    evidence_ids: list[str] = Field(min_length=1)


class CorrelationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hypotheses: list[WeakEdgeHypothesis] = Field(default_factory=list)


class GraphLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator_id: str


class GraphLookupResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)


class CorrelationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    center_indicator_id: str
    neighborhood_summary: dict[str, Any] = Field(default_factory=dict)
    candidate_pairs: list[dict[str, Any]] = Field(default_factory=list)
    available_evidence_ids: list[str] = Field(min_length=1)


@dataclass(frozen=True)
class CorrelationResult:
    hypotheses: tuple[WeakEdgeHypothesis, ...]
    requires_human_approval: bool
    rejected_reasons: tuple[str, ...]
    agent_result: AgentResult[CorrelationOutput]


class CorrelationAnalystAgent:
    """Inspects cluster neighbourhoods read-only and proposes weak edges only (INF-5)."""

    AGENT_NAME = "correlation_agent"

    def __init__(
        self,
        *,
        llm_client: LLMClientProtocol,
        opa_guard: OPAToolGuard | None = None,
        kill_switch: KillSwitchProtocol | None = None,
        trace_logger: TraceLogger | None = None,
        prompt_registry: PromptRegistry | None = None,
    ) -> None:
        self.runtime = AgentRuntime(
            llm_client=llm_client,
            opa_guard=opa_guard,
            kill_switch=kill_switch or InMemoryKillSwitch(),
            trace_logger=trace_logger,
        )
        self.prompts = prompt_registry or PromptRegistry()

    async def propose_hypotheses(
        self,
        inp: CorrelationInput,
        *,
        tools: dict[str, AgentTool[Any, Any]] | None = None,
    ) -> CorrelationResult:
        prompt = self.prompts.load("correlation_analyst", "v1")
        cfg = AgentRunConfig(
            agent_name=self.AGENT_NAME,
            prompt_version=prompt.version,
            prompt_hash=prompt.prompt_hash,
            max_steps=3,
            timeout_seconds=30.0,
            zone="core",
        )
        tool_plan = (
            [("lookup_domain_graph", {"indicator_id": inp.center_indicator_id})]
            if tools and "lookup_domain_graph" in tools
            else None
        )
        res = await self.runtime.run_structured(
            config=cfg,
            system_prompt=prompt.template_text,
            user_prompt=json.dumps(inp.model_dump(mode="json"), ensure_ascii=False),
            output_schema=CorrelationOutput,
            tools=tools,
            tool_plan=tool_plan,
        )

        if res.output is None:
            return CorrelationResult(
                hypotheses=(),
                requires_human_approval=True,
                rejected_reasons=(res.failure_reason or "correlation_failed",),
                agent_result=res,
            )

        valid_ids = set(inp.available_evidence_ids)
        accepted: list[WeakEdgeHypothesis] = []
        rejected: list[str] = []
        for h in res.output.hypotheses:
            unknown = [eid for eid in h.evidence_ids if eid not in valid_ids]
            if unknown:
                rejected.append(f"Rejected unknown evidence IDs: {unknown}")
                continue
            if h.src_indicator_id == h.dst_indicator_id:
                rejected.append("Rejected self-loop hypothesis")
                continue
            accepted.append(h)

        return CorrelationResult(
            hypotheses=tuple(accepted),
            requires_human_approval=True,
            rejected_reasons=tuple(rejected),
            agent_result=res,
        )
