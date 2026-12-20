"""Unit tests for Phase 7 NoticeJustificationAgent (NTC-7)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from trace_agents import (
    InMemoryKillSwitch,
    LLMResponse,
    NoticeJustificationAgent,
    NoticeJustificationInput,
)


class _MockNoticeLLM:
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
            tokens_in=60,
            tokens_out=35,
            latency_ms=3.0,
            model_version="qwen3-8b-mock",
            model_hash="sha256:mock",
        )


@pytest.mark.asyncio
async def test_notice_justification_agent_cites_verified_hashes_and_requires_approval() -> None:
    evidence_hash = "a" * 64
    llm = _MockNoticeLLM(
        {
            "justification_facts": (
                "Based on human-verified findings (investment_trading_scam), the domain "
                "solicited deposits with UPI VPA and impersonated a regulated broker."
            ),
            "cited_evidence_hashes": [evidence_hash],
        }
    )
    agent = NoticeJustificationAgent(llm_client=llm, kill_switch=InMemoryKillSwitch())
    inp = NoticeJustificationInput(
        url="https://fake-trade.example.in/invest",
        domain="fake-trade.example.in",
        verified_category="investment_trading_scam",
        confirmed_flags=["P01", "C01"],
        complaint_count=4,
        verified_by="usr-sup-1",
        evidence_hashes=[evidence_hash],
    )
    res = await agent.draft(inp)
    assert res.requires_human_approval is True
    assert res.output is not None
    assert res.output.cited_evidence_hashes == [evidence_hash]
    assert "investment_trading_scam" in res.output.justification_facts


@pytest.mark.asyncio
async def test_notice_justification_agent_rejects_ungrounded_hashes() -> None:
    llm = _MockNoticeLLM(
        {
            "justification_facts": (
                "Verified investment fraud infrastructure collecting funds via personal VPA."
            ),
            "cited_evidence_hashes": ["f" * 64],
        }
    )
    agent = NoticeJustificationAgent(llm_client=llm, kill_switch=InMemoryKillSwitch())
    inp = NoticeJustificationInput(
        url="https://fake-trade.example.in/invest",
        domain="fake-trade.example.in",
        verified_category="investment_trading_scam",
        confirmed_flags=["P01"],
        complaint_count=1,
        verified_by="usr-sup-1",
        evidence_hashes=["a" * 64],
    )
    res = await agent.draft(inp)
    assert res.requires_human_approval is True
    assert res.output is None
