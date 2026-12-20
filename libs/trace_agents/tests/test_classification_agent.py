"""Unit tests for the Fraud Classification Agent and evidence citation grounding (CLS-1..CLS-5)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from trace_agents import (
    ClassificationAgent,
    ClassificationInput,
    LLMResponse,
    load_fraud_categories,
)
from trace_domain import VerificationStatus


class _MockClassificationLLM:
    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._payloads = payloads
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
        idx = min(self.calls, len(self._payloads) - 1)
        self.calls += 1
        return LLMResponse(
            content=json.dumps(self._payloads[idx]),
            tokens_in=150,
            tokens_out=80,
            latency_ms=12.0,
            model_version="qwen3-8b-mock",
            model_hash="sha256:mock",
        )


@pytest.mark.asyncio
async def test_classification_agent_loads_21_categories_and_enforces_citations(
    tmp_path: Path,
) -> None:
    cats = load_fraud_categories()
    assert len(cats) >= 21
    assert any(c.id == "govt_scheme_impersonation" for c in cats)

    # CLS-4: Dynamic extensibility via categories YAML
    custom_yaml = tmp_path / "custom_categories.yaml"
    custom_yaml.write_text(
        "categories:\n  - id: custom_tax_refund_scam\n    label: Custom Tax Refund Scam\n",
        encoding="utf-8",
    )
    custom_cats = load_fraud_categories(custom_yaml)
    assert [c.id for c in custom_cats] == ["custom_tax_refund_scam"]

    inp = ClassificationInput(
        indicator_id="ind-001",
        url="http://scam-range:8099/sites/05-govt-scheme",
        complaint_narrative_summary="Fake govt DBT portal collecting Rs. 250 UTR",
        content_claims={"fake_govt_or_institutional_identity": True},
        payment_summary={"modes": ["upi"], "personal_payee": True},
        available_evidence_ids=["evd-dom-05", "evd-shot-05"],
    )

    # Valid cited response stays pending (recommendation-only per CLS-5)
    valid_llm = _MockClassificationLLM(
        [
            {
                "primary_category": "govt_scheme_impersonation",
                "secondary_categories": ["upi_qr_payment_scam"],
                "confidence": 0.94,
                "claims": [
                    {
                        "statement": "Portal displays synthetic national emblem claiming DBT grant",
                        "evidence_ids": ["evd-dom-05", "evd-shot-05"],
                    }
                ],
                "rationale": "Claims govt subsidy while collecting private UTR fee.",
                "evidence_ids": ["evd-dom-05", "evd-shot-05"],
            }
        ]
    )
    agent = ClassificationAgent(llm_client=valid_llm)
    res_ok = await agent.classify(inp)
    assert res_ok.citation_valid is True
    assert res_ok.output is not None
    assert res_ok.output.primary_category == "govt_scheme_impersonation"
    assert res_ok.verification_status == VerificationStatus.PENDING
    assert res_ok.recommendation_only is True

    # Hallucinated evidence ID rejected immediately (CLS-3)
    bad_llm = _MockClassificationLLM(
        [
            {
                "primary_category": "govt_scheme_impersonation",
                "secondary_categories": [],
                "confidence": 0.88,
                "claims": [
                    {
                        "statement": "Matches fake portal",
                        "evidence_ids": ["evd-hallucinated-999"],
                    }
                ],
                "rationale": "Hallucinated citation test",
                "evidence_ids": ["evd-hallucinated-999"],
            }
        ]
    )
    res_bad = await ClassificationAgent(llm_client=bad_llm).classify(inp)
    assert res_bad.citation_valid is False
    assert res_bad.output is None
    assert any("unknown evidence IDs" in err for err in res_bad.validation_errors)
