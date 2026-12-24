"""Bounded Navigation Agent (M7: NAV-1 to NAV-5) using libs/trace_agents."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Page
from pydantic import BaseModel, ConfigDict, Field

from trace_agents import (
    AgentRunConfig,
    AgentRuntime,
    KillSwitchProtocol,
    LLMClientProtocol,
    OPAToolGuard,
)
from trace_domain import FailureCode
from trace_worker_enclave.collector import classify_failure

MAX_NAV_STEPS = 8
MAX_NAV_SECONDS = 90.0

NAV_SYSTEM_PROMPT = """You are TRACE's bounded Navigation Agent inside an isolated Enclave.
Goal: passively navigate to payment, deposit, registration, or contact pages on the SAME site.
Rules:
1. NEVER submit forms, enter credentials, type into payment fields, or bypass CAPTCHAs.
2. Allowed actions ONLY:
   click_nonsubmit, goto_same_site, scroll, read_dom, screenshot, open_modal, stop.
3. On login wall, CAPTCHA, or after reaching payment/contact details, choose action='stop'.
4. Return ONLY valid JSON matching NavActionDecision."""


class NavActionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal[
        "click_nonsubmit",
        "goto_same_site",
        "scroll",
        "read_dom",
        "screenshot",
        "open_modal",
        "stop",
    ]
    target: str = Field(default="", max_length=512)
    reason: str = Field(min_length=1, max_length=512)


@dataclass(frozen=True)
class NavStepLog:
    step_no: int
    url: str
    observation_summary: str
    chosen_action: str
    target: str
    reason: str
    screenshot_sha256: str
    used_vlm_fallback: bool = False


@dataclass(frozen=True)
class NavResult:
    halt_reason: str
    failure_code: FailureCode | None
    steps: tuple[NavStepLog, ...]
    final_url: str
    elapsed_seconds: float


class BoundedNavigationAgent:
    """Executes up to 8 OPA-gated navigation steps within 90 seconds (NAV-1..NAV-5)."""

    AGENT_NAME = "navigation_agent"

    def __init__(
        self,
        *,
        llm_client: LLMClientProtocol,
        vlm_client: LLMClientProtocol | None = None,
        opa_guard: OPAToolGuard | None = None,
        kill_switch: KillSwitchProtocol | None = None,
        max_steps: int = MAX_NAV_STEPS,
        max_seconds: float = MAX_NAV_SECONDS,
    ) -> None:
        self.llm_client = llm_client
        self.vlm_client = vlm_client
        self.opa_guard = opa_guard or OPAToolGuard()
        self.kill_switch = kill_switch
        self.runtime = AgentRuntime(
            llm_client=llm_client, opa_guard=self.opa_guard, kill_switch=kill_switch
        )
        self.max_steps = min(max_steps, MAX_NAV_STEPS)
        self.max_seconds = min(max_seconds, MAX_NAV_SECONDS)

    async def navigate(self, page: Page, *, start_url: str) -> NavResult:
        t0 = time.monotonic()
        _start_parts = urlsplit(start_url)
        _start_origin = (
            _start_parts.scheme.lower(),
            (_start_parts.hostname or "").lower(),
            _start_parts.port or (443 if _start_parts.scheme.lower() == "https" else 80),
        )
        steps: list[NavStepLog] = []
        halt_reason = "completed"
        failure_code: FailureCode | None = None

        for step_no in range(1, self.max_steps + 1):
            elapsed = time.monotonic() - t0
            if elapsed >= self.max_seconds:
                halt_reason = "budget_timeout"
                break

            html = await page.content()
            visible_text = await page.inner_text("body")
            fc = classify_failure(http_status=200, html=html, url=page.url)
            if fc in (FailureCode.F02_LOGIN_REQUIRED, FailureCode.F06_CAPTCHA_BOT_PROTECTION):
                failure_code = fc
                halt_reason = f"halted_on_{fc.value}"
                break

            png_bytes = await page.screenshot(full_page=False)
            shot_sha = hashlib.sha256(png_bytes).hexdigest()

            links = await page.evaluate(
                """() => Array.from(document.querySelectorAll('a[href], button'))
                    .slice(0, 20)
                    .map(el => ({
                        tag: el.tagName.toLowerCase(),
                        text: (el.innerText || '').trim().slice(0, 80),
                        href: el.getAttribute('href') || '',
                        type: el.getAttribute('type') || ''
                    }))"""
            )
            opaque_dom = len(visible_text.strip()) < 40 and not links
            obs_summary = (
                f"url={page.url} text_len={len(visible_text)} "
                f"links={len(links)} opaque={opaque_dom}"
            )

            active_runtime = self.runtime
            used_vlm = False
            if opaque_dom and self.vlm_client is not None:
                active_runtime = AgentRuntime(
                    llm_client=self.vlm_client,
                    opa_guard=self.opa_guard,
                    kill_switch=self.kill_switch,
                )
                used_vlm = True

            prompt_payload = {
                "step": step_no,
                "max_steps": self.max_steps,
                "current_url": page.url,
                "opaque_dom": opaque_dom,
                "visible_text_excerpt": visible_text[:1000],
                "interactive_elements": links,
                "screenshot_sha256": shot_sha,
            }
            cfg = AgentRunConfig(
                agent_name=self.AGENT_NAME,
                prompt_version="v1",
                prompt_hash=hashlib.sha256(NAV_SYSTEM_PROMPT.encode("utf-8")).hexdigest(),
                max_steps=1,
                timeout_seconds=max(5.0, self.max_seconds - elapsed),
                zone="enclave",
            )
            res = await active_runtime.run_structured(
                config=cfg,
                system_prompt=NAV_SYSTEM_PROMPT,
                user_prompt=json.dumps(prompt_payload),
                output_schema=NavActionDecision,
            )
            if res.output is None:
                halt_reason = res.failure_reason or "llm_schema_failure"
                break

            decision = res.output
            steps.append(
                NavStepLog(
                    step_no=step_no,
                    url=page.url,
                    observation_summary=obs_summary,
                    chosen_action=decision.action,
                    target=decision.target,
                    reason=decision.reason,
                    screenshot_sha256=shot_sha,
                    used_vlm_fallback=used_vlm,
                )
            )
            if decision.action == "stop":
                halt_reason = "goal_reached_or_stopped"
                break

            # Pre-invocation OPA check before EVERY navigation tool execution
            await self.opa_guard.ensure_allowed(
                agent_name=self.AGENT_NAME,
                tool_name=decision.action,
                zone="enclave",
            )

            if decision.action == "goto_same_site" and decision.target:
                next_url = urljoin(page.url, decision.target)
                _np = urlsplit(next_url)
                _next_origin = (
                    _np.scheme.lower(),
                    (_np.hostname or "").lower(),
                    _np.port or (443 if _np.scheme.lower() == "https" else 80),
                )
                if _next_origin != _start_origin:
                    halt_reason = "cross_origin_blocked"
                    break
                await page.goto(next_url, wait_until="domcontentloaded", timeout=10000)
            elif decision.action in ("click_nonsubmit", "open_modal") and decision.target:
                loc = page.locator(decision.target).first
                is_submit_ctrl = await loc.evaluate(
                    """el => {
                        const t = (el.getAttribute('type') || '').toLowerCase();
                        const tag = el.tagName.toLowerCase();
                        if (t === 'submit' || (tag === 'input' && t === 'image')) return true;
                        if (tag === 'button' && (!t || t === 'submit') && el.closest('form')) {
                            return true;
                        }
                        return false;
                    }"""
                )
                if is_submit_ctrl:
                    halt_reason = "submit_button_guardrail_halt"
                    break
                await loc.click(timeout=5000)
            elif decision.action == "scroll":
                await page.evaluate("window.scrollBy(0, 600)")
            elif decision.action == "read_dom":
                await page.content()
            elif decision.action == "screenshot":
                await page.screenshot(full_page=True)
        else:
            halt_reason = "max_steps_reached"

        return NavResult(
            halt_reason=halt_reason,
            failure_code=failure_code,
            steps=tuple(steps),
            final_url=page.url,
            elapsed_seconds=round(time.monotonic() - t0, 3),
        )
