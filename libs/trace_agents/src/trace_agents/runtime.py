"""Thin auditable Pydantic v2 agent runtime (AGT-1 to AGT-4)."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from trace_agents.kill_switch import AgentKilledError, InMemoryKillSwitch, KillSwitchProtocol
from trace_agents.llm_client import LLMClientProtocol
from trace_agents.telemetry import AgentTraceEvent, ToolCallTrace, TraceLogger
from trace_agents.tools import AgentTool, OPAToolGuard, ToolDeniedError


@dataclass(frozen=True)
class AgentRunConfig:
    """Execution budgets and policy context for an agent run."""

    agent_name: str
    prompt_version: str
    prompt_hash: str
    max_steps: int = 4
    timeout_seconds: float = 20.0
    zone: str = "core"


@dataclass(frozen=True)
class AgentResult[OutT: BaseModel]:
    """Auditable outcome of running an agent."""

    status: str  # completed | human_review_required | killed | budget_exceeded
    output: OutT | None
    routed_to_human: bool
    repair_attempted: bool
    trace: AgentTraceEvent
    failure_reason: str | None = None


class AgentRuntime:
    """Zero-bloat Pydantic v2 agent runtime with OPA checks, 1 repair retry, and telemetry."""

    def __init__(
        self,
        *,
        llm_client: LLMClientProtocol,
        opa_guard: OPAToolGuard | None = None,
        kill_switch: KillSwitchProtocol | None = None,
        trace_logger: TraceLogger | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.opa_guard = opa_guard or OPAToolGuard()
        self.kill_switch = kill_switch or InMemoryKillSwitch()
        self.trace_logger = trace_logger or TraceLogger()

    async def invoke_tool(
        self,
        *,
        config: AgentRunConfig,
        tool: AgentTool[Any, Any],
        args: dict[str, Any],
        tool_traces: list[ToolCallTrace],
    ) -> BaseModel:
        if len(tool_traces) >= config.max_steps:
            raise TimeoutError(f"Agent '{config.agent_name}' exceeded max_steps={config.max_steps}")
        t0 = time.perf_counter()
        try:
            await self.opa_guard.ensure_allowed(
                agent_name=config.agent_name,
                tool_name=tool.name,
                zone=config.zone,
            )
        except ToolDeniedError as exc:
            tool_traces.append(
                ToolCallTrace(
                    tool_name=tool.name,
                    allowed_by_opa=False,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=str(exc),
                )
            )
            raise

        result: BaseModel = await tool.invoke(args)
        tool_traces.append(
            ToolCallTrace(
                tool_name=tool.name,
                allowed_by_opa=True,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        )
        return result

    async def run_structured[OutT: BaseModel](
        self,
        *,
        config: AgentRunConfig,
        system_prompt: str,
        user_prompt: str,
        output_schema: type[OutT],
        tools: dict[str, AgentTool[Any, Any]] | None = None,
        tool_plan: list[tuple[str, dict[str, Any]]] | None = None,
        grammar: str | None = None,
    ) -> AgentResult[OutT]:
        """Run optional OPA-checked tools + constrained JSON generation with 1 repair retry."""
        t0 = time.perf_counter()
        tool_traces: list[ToolCallTrace] = []
        tokens_in = 0
        tokens_out = 0
        model_version = "unknown"
        model_hash = "unknown"
        repair_attempted = False
        routed_to_human = False
        status = "completed"
        failure_reason: str | None = None
        parsed_output: OutT | None = None

        try:
            if not await self.kill_switch.is_enabled(config.agent_name):
                raise AgentKilledError(f"Agent '{config.agent_name}' disabled by kill switch")

            async def _execute() -> OutT | None:
                nonlocal tokens_in, tokens_out, model_version, model_hash, repair_attempted
                nonlocal routed_to_human, status, failure_reason

                tool_context_parts: list[str] = []
                if tool_plan:
                    registered = tools or {}
                    for tool_name, raw_args in tool_plan:
                        if tool_name not in registered:
                            await self.opa_guard.ensure_allowed(
                                agent_name=config.agent_name,
                                tool_name=tool_name,
                                zone=config.zone,
                            )
                            raise ValueError(f"Tool '{tool_name}' not registered")
                        tool_res = await self.invoke_tool(
                            config=config,
                            tool=registered[tool_name],
                            args=raw_args,
                            tool_traces=tool_traces,
                        )
                        tool_context_parts.append(f"{tool_name}: {tool_res.model_dump_json()}")

                effective_prompt = user_prompt
                if tool_context_parts:
                    effective_prompt = f"{user_prompt}\n\nTool Results:\n" + "\n".join(
                        tool_context_parts
                    )

                schema_dict = output_schema.model_json_schema()
                resp = await self.llm_client.generate_json(
                    system_prompt=system_prompt,
                    user_prompt=effective_prompt,
                    json_schema=schema_dict,
                    schema_name=output_schema.__name__,
                    grammar=grammar,
                )
                tokens_in += resp.tokens_in
                tokens_out += resp.tokens_out
                model_version = resp.model_version
                model_hash = resp.model_hash

                try:
                    return output_schema.model_validate_json(resp.content)
                except (ValidationError, ValueError) as first_err:
                    # Exactly 1 repair retry (AGT-2)
                    repair_attempted = True
                    repair_prompt = (
                        f"{effective_prompt}\n\n"
                        f"Your previous JSON output failed schema validation:\n{first_err}\n"
                        f"Previous output:\n{resp.content}\n"
                        "Return ONLY valid JSON matching the exact schema."
                    )
                    repair_resp = await self.llm_client.generate_json(
                        system_prompt=system_prompt,
                        user_prompt=repair_prompt,
                        json_schema=schema_dict,
                        schema_name=output_schema.__name__,
                        grammar=grammar,
                    )
                    tokens_in += repair_resp.tokens_in
                    tokens_out += repair_resp.tokens_out
                    try:
                        return output_schema.model_validate_json(repair_resp.content)
                    except (ValidationError, ValueError) as second_err:
                        routed_to_human = True
                        status = "human_review_required"
                        failure_reason = (
                            f"Schema validation failed after 1 repair retry: {second_err}"
                        )
                        return None

            parsed_output = await asyncio.wait_for(_execute(), timeout=config.timeout_seconds)

        except AgentKilledError as exc:
            status = "killed"
            routed_to_human = True
            failure_reason = str(exc)
        except TimeoutError as exc:
            status = "budget_exceeded"
            routed_to_human = True
            failure_reason = f"Budget exceeded: {exc}"
        except ToolDeniedError as exc:
            status = "human_review_required"
            routed_to_human = True
            failure_reason = str(exc)

        total_latency = round((time.perf_counter() - t0) * 1000.0, 2)
        trace = AgentTraceEvent(
            agent_name=config.agent_name,
            prompt_version=config.prompt_version,
            prompt_hash=config.prompt_hash,
            model_version=model_version,
            model_hash=model_hash,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=total_latency,
            tool_calls=tuple(tool_traces),
            repair_attempted=repair_attempted,
            routed_to_human=routed_to_human,
            status=status,
            error=failure_reason,
        )
        await self.trace_logger.record(trace)
        return AgentResult(
            status=status,
            output=parsed_output,
            routed_to_human=routed_to_human,
            repair_attempted=repair_attempted,
            trace=trace,
            failure_reason=failure_reason,
        )
