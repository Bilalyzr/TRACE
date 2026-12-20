"""Promptfoo-compatible Python provider executing TRACE's ExtractionAttributionAgent."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from eval.run_eval import DeterministicEvalLLM
from trace_agents import AgentRuntime, ExtractionAttributionAgent


def call_api(prompt: str, options: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    vars_dict = context.get("vars") or {}
    text = str(vars_dict.get("text") or prompt)

    async def _run() -> dict[str, Any]:
        runtime = AgentRuntime(llm_client=DeterministicEvalLLM())
        agent = ExtractionAttributionAgent(runtime=runtime)
        res = await agent.run(narrative=text)
        return {
            "output": json.dumps(
                [
                    {
                        "value": m.canonical_value,
                        "type": m.indicator_type.value,
                        "role": m.role.value,
                        "promoted": m.promote_to_indicator,
                    }
                    for m in res.merged_mentions
                ]
            )
        }

    return asyncio.run(_run())
