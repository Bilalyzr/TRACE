"""Phase 3 Integration Tests: Victim segregation, analyst corrections, and kill switch."""

from __future__ import annotations

import json
import time
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import get_app_sessionmaker
from trace_api.db.models import AuditEvent, Complaint, Indicator, Mention
from trace_api.main import app
from trace_api.routes.mentions import get_attribution_agent

from trace_agents import AgentRuntime, ExtractionAttributionAgent, LLMResponse, TraceLogger

pytestmark = pytest.mark.usefixtures("isolated_database")


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


class _TrapLLM:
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
        payload = json.loads(user_prompt)
        src: str = payload["normalized_text"]
        v_vpa = "victim.trap@oksbi"
        s_vpa = "fraud.mule@okicici"
        v_idx = src.index(v_vpa)
        s_idx = src.index(s_vpa)
        return LLMResponse(
            content=json.dumps(
                {
                    "mentions": [
                        {
                            "value": v_vpa,
                            "type": "upi_vpa",
                            "role": "victim",
                            "span_start": v_idx,
                            "span_end": v_idx + len(v_vpa),
                            "confidence": 0.96,
                            "rationale": "Complainant's own UPI handle",
                        },
                        {
                            "value": s_vpa,
                            "type": "upi_vpa",
                            "role": "suspect",
                            "span_start": s_idx,
                            "span_end": s_idx + len(s_vpa),
                            "confidence": 0.97,
                            "rationale": "Fraudster collection UPI",
                        },
                        {
                            "value": "hallucinated-evil.invalid",
                            "type": "domain",
                            "role": "suspect",
                            "span_start": 0,
                            "span_end": 10,
                            "confidence": 0.99,
                            "rationale": "Synthetic hallucination",
                        },
                    ]
                }
            ),
            tokens_in=120,
            tokens_out=85,
            latency_ms=4.2,
            model_version="qwen3-8b-int-test",
            model_hash="f" * 64,
        )


@pytest.mark.asyncio
async def test_attribution_victim_segregation_corrections_and_kill_switch() -> None:
    app_sm = get_app_sessionmaker()
    cid = uuid4()
    async with app_sm() as admin_sess:
        await admin_sess.execute(
            text("TRUNCATE TABLE mention, complaint, indicator, config_version CASCADE")
        )
        admin_sess.add(
            Complaint(
                id=cid,
                external_ref=f"NCRP-P3-{cid.hex[:8]}",
                ncrp_id=f"NCRP-P3-{cid.hex[:8]}",
                content_sha256="a" * 64,
                unit="hq",
                district="statewide",
                narrative_redacted=(
                    "Money debited from my UPI victim.trap@oksbi and sent to fraud.mule@okicici."
                ),
            )
        )
        await admin_sess.commit()

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())

    def _tok(sub: str, role: str) -> str:
        return jwt.encode(
            {
                "sub": sub,
                "preferred_username": sub,
                "iss": "http://keycloak:8080/realms/trace",
                "exp": now + 600,
                "iat": now,
                "auth_time": now,
                "realm_access": {"roles": [role]},
                "unit": "hq",
                "district": "statewide",
            },
            priv,
            algorithm="RS256",
            headers={"kid": "test-kid"},
        )

    analyst_tok = _tok("usr-ana-1", "analyst")
    auditor_tok = _tok("usr-aud-1", "auditor")
    cfg_tok = _tok("usr-cfg-1", "config_admin")

    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    app.dependency_overrides[get_attribution_agent] = lambda: ExtractionAttributionAgent(
        runtime=AgentRuntime(llm_client=_TrapLLM(), trace_logger=TraceLogger())
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            attr = await client.post(
                f"/v1/complaints/{cid}/attribute",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert attr.status_code == 200
            body = attr.json()
            assert body["rejected_hallucinations"] == 1
            assert body["agent_status"] == "completed"

            # EXT-7: Victim UPI must NEVER exist in indicator table; suspect UPI MUST exist
            async with app_sm() as check_sess:
                vic_ind = (
                    await check_sess.execute(
                        select(Indicator).where(Indicator.canonical_value == "victim.trap@oksbi")
                    )
                ).scalar_one_or_none()
                assert vic_ind is None

                sus_ind = (
                    await check_sess.execute(
                        select(Indicator).where(Indicator.canonical_value == "fraud.mule@okicici")
                    )
                ).scalar_one_or_none()
                assert sus_ind is not None

                sus_mention = (
                    await check_sess.execute(
                        select(Mention).where(
                            Mention.complaint_id == cid, Mention.mention_role == "suspect"
                        )
                    )
                ).scalar_one()

            # Analyst corrects mention role -> victim (severs indicator link & encrypts)
            patch = await client.patch(
                f"/v1/complaints/{cid}/mentions",
                headers={"Authorization": f"Bearer {analyst_tok}"},
                json={
                    "corrections": [
                        {
                            "mention_id": str(sus_mention.id),
                            "corrected_role": "victim",
                            "notes": "Reclassified after callback verification",
                        }
                    ]
                },
            )
            assert patch.status_code == 200
            assert patch.json()["updated_count"] == 1

            # Export corrections JSONL: denied for analyst, allowed for auditor
            deny_exp = await client.get(
                "/v1/eval/export-corrections",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert deny_exp.status_code == 403

            ok_exp = await client.get(
                "/v1/eval/export-corrections",
                headers={"Authorization": f"Bearer {auditor_tok}"},
            )
            assert ok_exp.status_code == 200
            assert "Reclassified after callback verification" in ok_exp.text

            # Model promotion blocked when eval_passed=false, allowed when eval_passed=true
            deny_promo = await client.post(
                "/v1/models/promote",
                headers={"Authorization": f"Bearer {cfg_tok}"},
                json={
                    "artifact_type": "prompt",
                    "artifact_id": "extraction_attribution",
                    "version_tag": "v1",
                    "sha256": "a" * 64,
                    "eval_passed": False,
                },
            )
            assert deny_promo.status_code == 400

            ok_promo = await client.post(
                "/v1/models/promote",
                headers={"Authorization": f"Bearer {cfg_tok}"},
                json={
                    "artifact_type": "prompt",
                    "artifact_id": "extraction_attribution",
                    "version_tag": "v1",
                    "sha256": "a" * 64,
                    "eval_passed": True,
                    "eval_metrics": {"f1": 1.0},
                },
            )
            assert ok_promo.status_code == 200

            # Kill switch toggle in Valkey + audit_event
            ks_resp = await client.post(
                "/v1/agents/extraction_attribution_agent/kill-switch",
                headers={"Authorization": f"Bearer {cfg_tok}"},
                json={"enabled": False, "reason": "Drift audit"},
            )
            assert ks_resp.status_code == 200
            assert ks_resp.json()["enabled"] is False

            # Restore kill switch
            await client.post(
                "/v1/agents/extraction_attribution_agent/kill-switch",
                headers={"Authorization": f"Bearer {cfg_tok}"},
                json={"enabled": True, "reason": "Restored"},
            )

            async with app_sm() as audit_check:
                ev = (
                    await audit_check.execute(
                        select(AuditEvent).where(AuditEvent.action == "agent:kill_switch").limit(1)
                    )
                ).scalar_one_or_none()
                assert ev is not None
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_in02_victim_mention_never_promoted_to_suspect() -> None:
    """IN-02: mention_role='victim' stays victim, encrypted PII, never promoted to suspect."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    analyst_tok = jwt.encode(
        {
            "sub": "usr-anl-in02",
            "preferred_username": "analyst.in02",
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "exp": now + 600,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["analyst"]},
            "unit": "hq",
            "district": "statewide",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-in02"},
    )

    comp_id = uuid4()
    app_sm = get_app_sessionmaker()
    async with app_sm() as sess:
        sess.add(
            Complaint(
                id=comp_id,
                external_ref=f"IN02-{comp_id.hex[:8]}",
                ncrp_id=f"IN02-{comp_id.hex[:8]}",
                content_sha256="c" * 64,
                file_sha256="d" * 64,
                source_sheet="Sheet1",
                source_row_number=1,
                language="english",
                unit="hq",
                district="statewide",
                fraud_category="upi_qr_payment_scam",
                narrative_redacted=(
                    "Sent Rs 2000 from my UPI victim.trap@oksbi to fraud.mule@okicici."
                ),
            )
        )
        await sess.commit()

    trap_agent = ExtractionAttributionAgent(runtime=AgentRuntime(llm_client=_TrapLLM()))
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    app.dependency_overrides[get_attribution_agent] = lambda: trap_agent
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/v1/complaints/{comp_id}/attribute",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert resp.status_code == 200

        async with app_sm() as verify_sess:
            mentions = (
                (await verify_sess.execute(select(Mention).where(Mention.complaint_id == comp_id)))
                .scalars()
                .all()
            )
            victim_rows = [m for m in mentions if m.is_victim_pii]
            assert len(victim_rows) >= 1
            for vm in victim_rows:
                assert vm.mention_role == "victim"
                assert vm.mention_role != "suspect"
                assert vm.indicator_id is None

            leaked_ind = (
                await verify_sess.execute(
                    select(Indicator).where(Indicator.canonical_value == "victim.trap@oksbi")
                )
            ).scalar_one_or_none()
            assert leaked_ind is None
    finally:
        app.dependency_overrides.clear()
