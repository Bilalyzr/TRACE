"""Notice Justification Agent drafting factual notice paragraphs from verified records (NTC-7)."""

from __future__ import annotations

import json
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from trace_agents.kill_switch import InMemoryKillSwitch, KillSwitchProtocol
from trace_agents.llm_client import LLMClientProtocol
from trace_agents.prompt_registry import PromptRegistry
from trace_agents.runtime import AgentResult, AgentRunConfig, AgentRuntime
from trace_agents.telemetry import TraceLogger
from trace_agents.tools import OPAToolGuard


class NoticeJustificationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification_facts: str = Field(min_length=20)
    cited_evidence_hashes: list[str] = Field(min_length=1)


class NoticeJustificationInput(BaseModel):
    """Human-verified inputs ONLY (never unverified AI guesses or victim PII)."""

    model_config = ConfigDict(extra="forbid")

    url: str
    domain: str
    verified_category: str
    confirmed_flags: list[str] = Field(default_factory=list)
    complaint_count: int = Field(ge=0)
    verified_by: str
    evidence_hashes: list[str] = Field(min_length=1)


@dataclass(frozen=True)
class NoticeJustificationResult:
    output: NoticeJustificationOutput | None
    requires_human_approval: bool
    agent_result: AgentResult[NoticeJustificationOutput]


class NoticeJustificationAgent:
    """Drafts `{justification_facts}` solely from verified facts (PRD Sec 5, NTC-7)."""

    AGENT_NAME = "notice_draft_agent"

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

    async def draft(self, inp: NoticeJustificationInput) -> NoticeJustificationResult:
        prompt = self.prompts.load("notice_justification", "v1")
        cfg = AgentRunConfig(
            agent_name=self.AGENT_NAME,
            prompt_version=prompt.version,
            prompt_hash=prompt.prompt_hash,
            max_steps=2,
            timeout_seconds=20.0,
            zone="core",
        )
        res = await self.runtime.run_structured(
            config=cfg,
            system_prompt=prompt.template_text,
            user_prompt=json.dumps(inp.model_dump(mode="json"), ensure_ascii=False),
            output_schema=NoticeJustificationOutput,
        )
        out = res.output
        if out is not None:
            valid_hashes = set(inp.evidence_hashes)
            if not set(out.cited_evidence_hashes).issubset(valid_hashes):
                out = None
        return NoticeJustificationResult(
            output=out,
            requires_human_approval=True,
            agent_result=res,
        )
