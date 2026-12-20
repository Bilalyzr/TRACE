"""Unit tests for Phase 6 Correlation Analyst Agent (INF-5) and Change-Triage Agent (MON-3)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from trace_agents.correlation_agent import GraphLookupArgs, GraphLookupResult

from trace_agents import (
    AgentTool,
    ChangeTriageAgent,
    ChangeTriageInput,
    CorrelationAnalystAgent,
    CorrelationInput,
    InMemoryKillSwitch,
    LLMResponse,
    OPAToolGuard,
)


class _MockJSONLLM:
    def __init__(self, payload: dict[str, Any] | str) -> None:
        self._payload = payload

    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str = "structured_output",
        grammar: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        content = self._payload if isinstance(self._payload, str) else json.dumps(self._payload)
        return LLMResponse(
            content=content,
            tokens_in=80,
            tokens_out=40,
            latency_ms=4.0,
            model_version="qwen3-8b-mock",
            model_hash="abc",
        )


class _AllowCorrelationOPAGuard(OPAToolGuard):
    async def is_allowed(self, *, agent_name: str, tool_name: str, zone: str = "core") -> bool:
        return agent_name == "correlation_agent" and tool_name == "lookup_domain_graph"


@pytest.mark.asyncio
async def test_correlation_analyst_proposes_weak_edges_only_and_rejects_exact() -> None:
    async def _lookup(args: GraphLookupArgs) -> GraphLookupResult:
        return GraphLookupResult(nodes=[{"id": args.indicator_id}], edges=[])

    tool = AgentTool(
        name="lookup_domain_graph",
        description="Read neighborhood",
        input_schema=GraphLookupArgs,
        output_schema=GraphLookupResult,
        handler=_lookup,
    )

    valid_llm = _MockJSONLLM(
        {
            "hypotheses": [
                {
                    "src_indicator_id": "ind-1",
                    "dst_indicator_id": "ind-2",
                    "edge_hypothesis": "Similar Telegram support template",
                    "type": "weak",
                    "confidence": 0.77,
                    "reason": "Both pages share @apex_quantum_desk support handle string.",
                    "evidence_ids": ["evd-dom-1", "evd-dom-2"],
                }
            ]
        }
    )
    agent = CorrelationAnalystAgent(llm_client=valid_llm, opa_guard=_AllowCorrelationOPAGuard())
    res = await agent.propose_hypotheses(
        CorrelationInput(
            center_indicator_id="ind-1",
            available_evidence_ids=["evd-dom-1", "evd-dom-2"],
        ),
        tools={"lookup_domain_graph": tool},
    )
    assert res.requires_human_approval is True
    assert len(res.hypotheses) == 1
    assert res.hypotheses[0].type == "weak"

    # Attempting to output type="exact" fails schema validation & repair retry cleanly
    exact_llm = _MockJSONLLM(
        {
            "hypotheses": [
                {
                    "src_indicator_id": "ind-1",
                    "dst_indicator_id": "ind-2",
                    "edge_hypothesis": "Illegal exact attempt",
                    "type": "exact",
                    "confidence": 0.99,
                    "reason": "Should fail",
                    "evidence_ids": ["evd-dom-1"],
                }
            ]
        }
    )
    res_bad = await CorrelationAnalystAgent(
        llm_client=exact_llm, opa_guard=_AllowCorrelationOPAGuard()
    ).propose_hypotheses(
        CorrelationInput(center_indicator_id="ind-1", available_evidence_ids=["evd-dom-1"])
    )
    assert res_bad.hypotheses == ()
    assert res_bad.agent_result.routed_to_human is True


@pytest.mark.asyncio
async def test_change_triage_agent_always_fires_mandated_alerts_even_when_killed() -> None:
    ks = InMemoryKillSwitch()
    ks.disable("change_triage_agent")
    mandated = [{"severity": "high", "rule_code": "MON_PAYMENT_ID_CHANGED", "title": "VPA rotated"}]
    agent = ChangeTriageAgent(
        llm_client=_MockJSONLLM(
            {"severity": "low", "summary": "ok", "recommended_action": "acknowledge"}
        ),
        kill_switch=ks,
    )
    res = await agent.triage(
        ChangeTriageInput(
            indicator_id="ind-1",
            canonical_value="http://scam.invalid",
            diff={"payment_identifiers": {"added": ["new@ybl"]}},
            rule_mandated_alerts=mandated,
        )
    )
    assert len(res.mandated_alerts) == 1
    assert res.mandated_alerts[0]["rule_code"] == "MON_PAYMENT_ID_CHANGED"
