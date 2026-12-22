"""Unit tests for libs/trace_agents runtime, OPA tool guard, repair retry, and attribution."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from pydantic import BaseModel

from trace_agents import (
    AgentRunConfig,
    AgentRuntime,
    AgentTool,
    AgentTraceEvent,
    AttributedMention,
    ConstrainedLLMClient,
    ExtractionAttributionAgent,
    GLiNERAdapter,
    InMemoryKillSwitch,
    LLMResponse,
    OPAToolGuard,
    PromptRegistry,
    TraceLogger,
    load_model_manifest,
    merge_attributions,
    validate_span_grounding,
)
from trace_domain import IndicatorType, MentionRole
from trace_extract import extract_indicators


class _SimpleOutput(BaseModel):
    answer: str
    score: float


class _DummyToolIn(BaseModel):
    domain: str


class _DummyToolOut(BaseModel):
    risk: float


class _SequenceLLM:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls = 0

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
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return LLMResponse(
            content=self._responses[idx],
            tokens_in=40,
            tokens_out=20,
            latency_ms=1.5,
            model_version="qwen3-8b-test",
            model_hash="a" * 64,
        )


class _AllowRulesGuard(OPAToolGuard):
    async def is_allowed(self, *, agent_name: str, tool_name: str, zone: str = "core") -> bool:
        return agent_name == "triage_agent" and tool_name == "run_deterministic_rules"


def test_agent_runtime_repair_retry_human_fallback_and_kill_switch() -> None:
    traces: list[AgentTraceEvent] = []

    async def _sink(ev: AgentTraceEvent) -> None:
        traces.append(ev)

    # 1. Invalid JSON on first try -> 1 repair retry succeeds
    llm_ok = _SequenceLLM(["{bad json", json.dumps({"answer": "ok", "score": 0.9})])
    rt_ok = AgentRuntime(
        llm_client=llm_ok,
        opa_guard=_AllowRulesGuard(),
        trace_logger=TraceLogger(audit_callback=_sink),
    )
    cfg = AgentRunConfig(agent_name="triage_agent", prompt_version="v1", prompt_hash="b" * 64)
    res = asyncio.run(
        rt_ok.run_structured(
            config=cfg,
            system_prompt="sys",
            user_prompt="usr",
            output_schema=_SimpleOutput,
        )
    )
    assert res.status == "completed"
    assert res.repair_attempted is True
    assert res.routed_to_human is False
    assert res.output is not None and res.output.answer == "ok"
    assert llm_ok.calls == 2

    # 2. Invalid JSON on both tries -> routed to human review (exactly 1 retry)
    llm_bad = _SequenceLLM(["{bad1", "{bad2", json.dumps({"answer": "ignored", "score": 1.0})])
    rt_bad = AgentRuntime(llm_client=llm_bad, trace_logger=TraceLogger(audit_callback=_sink))
    res_bad = asyncio.run(
        rt_bad.run_structured(
            config=cfg,
            system_prompt="sys",
            user_prompt="usr",
            output_schema=_SimpleOutput,
        )
    )
    assert res_bad.status == "human_review_required"
    assert res_bad.routed_to_human is True
    assert res_bad.repair_attempted is True
    assert llm_bad.calls == 2

    # 3. Kill switch disables agent immediately
    ks = InMemoryKillSwitch(disabled_agents={"triage_agent"})
    rt_killed = AgentRuntime(llm_client=llm_ok, kill_switch=ks)
    res_killed = asyncio.run(
        rt_killed.run_structured(
            config=cfg,
            system_prompt="sys",
            user_prompt="usr",
            output_schema=_SimpleOutput,
        )
    )
    assert res_killed.status == "killed"
    assert res_killed.routed_to_human is True
    assert len(traces) == 2


def test_opa_tool_guard_and_constrained_payload_formats() -> None:
    async def _handler(inp: _DummyToolIn) -> _DummyToolOut:
        return _DummyToolOut(risk=0.75)

    tool = AgentTool(
        name="send_notice",
        description="forbidden",
        input_schema=_DummyToolIn,
        output_schema=_DummyToolOut,
        handler=_handler,
    )
    llm = _SequenceLLM([json.dumps({"answer": "ok", "score": 0.5})])
    rt = AgentRuntime(llm_client=llm, opa_guard=_AllowRulesGuard())
    cfg = AgentRunConfig(agent_name="triage_agent", prompt_version="v1", prompt_hash="c" * 64)
    res = asyncio.run(
        rt.run_structured(
            config=cfg,
            system_prompt="sys",
            user_prompt="usr",
            output_schema=_SimpleOutput,
            tools={"send_notice": tool},
            tool_plan=[("send_notice", {"domain": "evil.top"})],
        )
    )
    assert res.status == "human_review_required"
    assert res.routed_to_human is True
    assert res.trace.tool_calls[0].allowed_by_opa is False

    llama_client = ConstrainedLLMClient(backend="llamacpp")
    vllm_client = ConstrainedLLMClient(backend="vllm")
    schema = _SimpleOutput.model_json_schema()
    p_llama = llama_client.build_request_payload(
        system_prompt="s",
        user_prompt="u",
        json_schema=schema,
        schema_name="Simple",
        grammar="root ::= {}",
        temperature=0.0,
    )
    p_vllm = vllm_client.build_request_payload(
        system_prompt="s",
        user_prompt="u",
        json_schema=schema,
        schema_name="Simple",
        grammar=None,
        temperature=0.0,
    )
    assert "grammar" in p_llama and "json_schema" in p_llama
    assert "guided_json" in p_vllm


def test_span_grounding_merge_policy_victim_segregation_and_registries() -> None:
    manifest = load_model_manifest()
    assert {"Qwen3-14B", "Qwen3-32B", "Qwen2.5-VL-7B-Instruct", "bge-m3"} <= {
        m.id for m in manifest
    }

    tpl = PromptRegistry().load("extraction_attribution", "v1")
    assert len(tpl.prompt_hash) == 64

    ner = GLiNERAdapter()
    ents = ner.extract_entities("Downloaded RupeeFlash App impersonating SBI Bank on evil-site.xyz")
    assert len(ents) >= 2

    src = "Send money from my UPI victim99@oksbi to scammer@okicici via https://evil.top/pay"
    det = extract_indicators(src, include_tanglish=False)
    llm_mentions = [
        AttributedMention(
            value="victim99@oksbi",
            type=IndicatorType.UPI_VPA,
            role=MentionRole.VICTIM,
            span_start=0,
            span_end=1,
            confidence=0.95,
            rationale="Belongs to complainant",
        ),
        AttributedMention(
            value="scammer@okicici",
            type=IndicatorType.UPI_VPA,
            role=MentionRole.SUSPECT,
            span_start=0,
            span_end=1,
            confidence=0.95,
            rationale="Suspect collection handle",
        ),
        AttributedMention(
            value="https://hallucinated-ghost.invalid",
            type=IndicatorType.URL,
            role=MentionRole.SUSPECT,
            span_start=0,
            span_end=10,
            confidence=0.99,
            rationale="Hallucinated",
        ),
    ]
    assert validate_span_grounding(llm_mentions[2], src) is None

    merged, rejected = merge_attributions(
        source_text=src,
        deterministic_hits=det.indicators,
        llm_mentions=llm_mentions,
    )
    assert len(rejected) == 1
    assert rejected[0].value == "https://hallucinated-ghost.invalid"

    by_val = {m.canonical_value: m for m in merged}
    assert by_val["victim99@oksbi"].is_victim_pii is True
    assert by_val["victim99@oksbi"].promote_to_indicator is False
    assert by_val["scammer@okicici"].confidence_tier == "high"
    assert by_val["scammer@okicici"].promote_to_indicator is True

    # End-to-end ExtractionAttributionAgent with mock LLM
    agent_llm = _SequenceLLM([json.dumps({"mentions": [m.model_dump() for m in llm_mentions]})])
    agent = ExtractionAttributionAgent(runtime=AgentRuntime(llm_client=agent_llm))
    agent_out = asyncio.run(agent.run(narrative=src))
    assert len(agent_out.rejected_hallucinations) == 1
