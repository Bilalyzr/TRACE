"""Unit tests for Enclave guardrails, quarantine scanner, nav agent, enricher, and worker."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from trace_worker_enclave.enricher import (
    CircuitBreaker,
    SourceRateLimiter,
    detect_cdn_waf,
    lookup_ip_asn_geo,
)
from trace_worker_enclave.mitmproxy_guard import GuardrailPolicyEngine
from trace_worker_enclave.nav_agent import BoundedNavigationAgent
from trace_worker_enclave.quarantine import QuarantineScanner
from trace_worker_enclave.worker import process_enrich_message

from trace_agents import LLMResponse, OPAToolGuard, ToolDeniedError
from trace_domain import CollectRequest, EnrichRequest, FailureCode
from trace_evidence import EnvelopeSignatureError, sign_nats_envelope, verify_nats_envelope


def test_mitmproxy_guard_policy_blocks_mutations_bodies_and_quarantines(tmp_path: Path) -> None:
    log_path = tmp_path / "guard.jsonl"
    q_dir = tmp_path / "quarantine"
    engine = GuardrailPolicyEngine(
        max_requests_per_domain_per_min=3,
        max_crawl_budget=5,
        log_path=log_path,
        quarantine_dir=q_dir,
    )

    assert engine.evaluate_request(method="GET", url="http://a.invalid/1", body=b"")[0] == 0
    assert engine.evaluate_request(method="HEAD", url="http://a.invalid/2", body=None)[0] == 0

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        code, reason = engine.evaluate_request(
            method=method, url="http://a.invalid/submit", body=b""
        )
        assert code == 403
        assert "GUARD_BLOCKED" in reason

    # GET with non-empty body blocked
    code, _ = engine.evaluate_request(method="GET", url="http://a.invalid/x", body=b"secret=1")
    assert code == 403

    # Rate limit triggers at 4th allowed GET to same host
    assert engine.evaluate_request(method="GET", url="http://a.invalid/3", body=b"")[0] == 0
    code_rl, _ = engine.evaluate_request(method="GET", url="http://a.invalid/4", body=b"")
    assert code_rl == 429

    # Download quarantine without execution + HAR capture
    payload = b"PK\x03\x04AndroidManifest.xml_synthetic_trap"
    engine.record_response(
        method="GET",
        url="http://a.invalid/app.apk",
        status_code=200,
        headers={"content-disposition": 'attachment; filename="app.apk"'},
        content=payload,
    )
    assert len(engine.har_entries) == 1
    assert len(engine.quarantined_downloads) == 1
    q_entry = engine.quarantined_downloads[0]
    assert q_entry["sha256"] == hashlib.sha256(payload).hexdigest()
    assert Path(q_entry["quarantine_path"]).exists()

    # Logged events written as JSONL
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 6
    assert json.loads(lines[0])["event"] == "GUARDRAIL_BLOCKED"


def test_quarantine_scanner_yara_flags_eicar_and_apk(tmp_path: Path) -> None:
    scanner = QuarantineScanner(tmp_path / "q", clamav_host="127.0.0.1", clamav_port=65530)
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    res_eicar = scanner.scan_and_quarantine(eicar, filename="eicar-test.txt")
    assert res_eicar.status == "quarantined_malicious"
    assert "EICAR_Test_Signature" in res_eicar.yara_matches
    assert Path(res_eicar.quarantine_path).exists()

    apk = b"PK\x03\x04...AndroidManifest.xml...package='invalid.trace.lab.kyc'...RECEIVE_SMS"
    res_apk = scanner.scan_and_quarantine(apk, filename="update-kyc.apk")
    assert res_apk.status == "quarantined_malicious"
    assert "Suspicious_Android_APK_Dropper" in res_apk.yara_matches


class _FakeNavLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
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
            content=json.dumps(self._responses[idx]),
            tokens_in=40,
            tokens_out=20,
            latency_ms=5.0,
            model_version="qwen3-8b-mock",
            model_hash="abc123",
        )


class _FakePage:
    def __init__(self, *, url: str, html: str, text: str, links: list[dict[str, str]]) -> None:
        self.url = url
        self._html = html
        self._text = text
        self._links = links
        self.scrolls = 0

    async def content(self) -> str:
        return self._html

    async def inner_text(self, selector: str) -> str:
        return self._text

    async def screenshot(self, *, full_page: bool = False) -> bytes:
        return b"\x89PNG\r\n\x1a\nMOCK"

    async def evaluate(self, script: str) -> Any:
        if "scrollBy" in script:
            self.scrolls += 1
            return None
        return self._links

    async def goto(self, url: str, **kwargs: Any) -> None:
        self.url = url


class _AllowNavOPAGuard(OPAToolGuard):
    async def is_allowed(self, *, agent_name: str, tool_name: str, zone: str = "core") -> bool:
        if zone != "enclave" or agent_name != "navigation_agent":
            return False
        return tool_name in {
            "click_nonsubmit",
            "goto_same_site",
            "scroll",
            "read_dom",
            "screenshot",
            "open_modal",
        }


@pytest.mark.asyncio
async def test_nav_agent_vlm_fallback_and_login_halt() -> None:
    text_llm = _FakeNavLLM([{"action": "stop", "target": "", "reason": "Text stop"}])
    vlm_llm = _FakeNavLLM(
        [
            {"action": "scroll", "target": "", "reason": "Inspect below fold"},
            {"action": "stop", "target": "", "reason": "Reached payment info"},
        ]
    )
    agent = BoundedNavigationAgent(
        llm_client=text_llm,
        vlm_client=vlm_llm,
        opa_guard=_AllowNavOPAGuard(),
        max_steps=8,
        max_seconds=30.0,
    )
    # Opaque DOM triggers Qwen-VL fallback
    opaque_page = _FakePage(
        url="http://scam.invalid/",
        html="<html><body><canvas></canvas></body></html>",
        text="",
        links=[],
    )
    res = await agent.navigate(opaque_page, start_url="http://scam.invalid/")  # type: ignore[arg-type]
    assert res.halt_reason == "goal_reached_or_stopped"
    assert len(res.steps) == 2
    assert res.steps[0].used_vlm_fallback is True
    assert text_llm.calls == 0
    assert vlm_llm.calls == 2
    assert opaque_page.scrolls == 1

    # Login wall halts immediately before calling LLM
    login_page = _FakePage(
        url="http://scam.invalid/login",
        html=(
            "<html><body><p>Member Authentication Required — Sign in to continue</p></body></html>"
        ),
        text="Member Authentication Required — Sign in to continue",
        links=[],
    )
    res_login = await agent.navigate(login_page, start_url="http://scam.invalid/login")  # type: ignore[arg-type]
    assert res_login.failure_code == FailureCode.F02_LOGIN_REQUIRED
    assert res_login.steps == ()

    # Fail-closed OPA check raises ToolDeniedError on disallowed tool
    with pytest.raises(ToolDeniedError):
        await _AllowNavOPAGuard().ensure_allowed(
            agent_name="navigation_agent", tool_name="submit_form", zone="enclave"
        )


def test_enricher_offline_asn_cdn_circuit_breaker_and_ratelimiter() -> None:
    asn_cf = lookup_ip_asn_geo("104.16.10.5")
    assert asn_cf is not None
    assert asn_cf["asn"] == 13335
    assert "Cloudflare" in str(asn_cf["org"])

    cdn = detect_cdn_waf(
        cnames=["cdn.cloudflare.net"],
        asn_org=str(asn_cf["org"]),
        headers={"cf-ray": "12345-MAA"},
    )
    assert cdn == "cloudflare"

    cb = CircuitBreaker(failure_threshold=2, recovery_seconds=60.0)
    cb.record_failure("crtsh")
    assert cb.is_open("crtsh") is False
    cb.record_failure("crtsh")
    assert cb.is_open("crtsh") is True

    rl = SourceRateLimiter(max_calls_per_minute=2)
    assert rl.allow("crtsh") is True
    assert rl.allow("crtsh") is True
    assert rl.allow("crtsh") is False


@pytest.mark.asyncio
async def test_enclave_worker_process_enrich_message_signed_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    core_priv = Ed25519PrivateKey.generate()
    core_pub_hex = core_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    enclave_priv = Ed25519PrivateKey.generate()
    enclave_pub_hex = enclave_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    class _StubEnricher:
        async def enrich_domain(self, domain: str) -> Any:
            class _Bundle:
                observations = (
                    {
                        "source": "dns_asn_cdn",
                        "observation_type": "dns",
                        "payload": {"a": ["104.16.1.1"]},
                    },
                )

            return _Bundle()

    req = EnrichRequest(
        job_id=uuid4(),
        domain="example.invalid",
        egress_profile="enclave-default",
        nav_budget=1,
    )
    env = sign_nats_envelope(subject="enrich.request", model=req, private_key=core_priv)

    out_bytes = await process_enrich_message(
        env.model_dump_json().encode("utf-8"),
        signing_key=enclave_priv,
        trusted_keys={core_pub_hex},
        enricher=_StubEnricher(),  # type: ignore[arg-type]
    )
    from trace_domain import EnrichResult

    decoded = verify_nats_envelope(
        out_bytes,
        expected_subject="enrich.result",
        schema_cls=EnrichResult,
        trusted_public_keys_hex={enclave_pub_hex},
    )
    assert decoded.job_id == req.job_id
    assert decoded.success is True
    assert decoded.observations[0]["source"] == "dns_asn_cdn"

    # Spoofed request with untrusted key fails
    bad_req = CollectRequest.model_validate({"url": "https://example.invalid"})
    bad_env = sign_nats_envelope(subject="collect.request", model=bad_req, private_key=core_priv)
    with pytest.raises(EnvelopeSignatureError):
        verify_nats_envelope(
            bad_env.model_dump_json().encode("utf-8"),
            expected_subject="collect.request",
            schema_cls=CollectRequest,
            trusted_public_keys_hex={enclave_pub_hex},
        )
