"""Website & Fraud Classification Agent (M12: CLS-1..CLS-5)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from trace_agents.kill_switch import InMemoryKillSwitch, KillSwitchProtocol
from trace_agents.llm_client import LLMClientProtocol
from trace_agents.prompt_registry import PromptRegistry
from trace_agents.runtime import AgentResult, AgentRunConfig, AgentRuntime
from trace_agents.telemetry import TraceLogger
from trace_agents.tools import OPAToolGuard
from trace_domain import FraudCategory, VerificationStatus


@dataclass(frozen=True)
class FraudCategoryDef:
    id: str
    label: str


@lru_cache(maxsize=4)
def load_fraud_categories(config_path: str | Path | None = None) -> tuple[FraudCategoryDef, ...]:
    """Load extensible fraud categories from config/categories.yaml (CLS-1, CLS-4)."""
    candidates = [
        Path(config_path) if config_path else None,
        Path("config/categories.yaml"),
        Path(__file__).resolve().parents[4] / "config" / "categories.yaml",
    ]
    for path in candidates:
        if path is not None and path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            cats: list[FraudCategoryDef] = []
            for item in data.get("categories", []):
                if isinstance(item, dict) and item.get("id"):
                    cats.append(
                        FraudCategoryDef(
                            id=str(item["id"]).strip(),
                            label=str(item.get("label") or item["id"]).strip(),
                        )
                    )
            if cats:
                return tuple(cats)
    return tuple(
        FraudCategoryDef(id=fc.value, label=fc.value.replace("_", " ").title())
        for fc in FraudCategory
    )


class ClassificationClaim(BaseModel):
    """Individual classification claim grounded in >= 1 valid evidence ID (CLS-3)."""

    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=1)
    evidence_ids: list[str] = Field(min_length=1)


class ClassificationOutput(BaseModel):
    """Structured constrained-JSON output from the Classification Agent."""

    model_config = ConfigDict(extra="forbid")

    primary_category: str = Field(min_length=1)
    website_type: str | None = None
    fraud_type: str | None = None
    secondary_categories: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    claims: list[ClassificationClaim] = Field(min_length=1)
    rationale: str = Field(min_length=1)
    evidence_ids: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_all_claim_citations_listed(self) -> ClassificationOutput:
        cited_in_claims = {eid for c in self.claims for eid in c.evidence_ids}
        if not cited_in_claims.issubset(set(self.evidence_ids)):
            missing = sorted(cited_in_claims - set(self.evidence_ids))
            raise ValueError(f"evidence_ids missing cited claim IDs: {missing}")
        return self


class ClassificationInput(BaseModel):
    """Aggregated M2-M11 features & available evidence IDs fed to Classification Agent (CLS-2)."""

    model_config = ConfigDict(extra="forbid")

    indicator_id: str
    url: str
    complaint_narrative_summary: str = ""
    url_lookalike_features: dict[str, Any] = Field(default_factory=dict)
    content_claims: dict[str, Any] = Field(default_factory=dict)
    page_forms: dict[str, Any] = Field(default_factory=dict)
    payment_summary: dict[str, Any] = Field(default_factory=dict)
    domain_infra: dict[str, Any] = Field(default_factory=dict)
    blacklist_hits: list[dict[str, Any]] = Field(default_factory=list)
    similar_verified_sites: list[dict[str, Any]] = Field(default_factory=list)
    indicator_history: dict[str, Any] = Field(default_factory=dict)
    available_evidence_ids: list[str] = Field(min_length=1)


@dataclass(frozen=True)
class ClassificationResult:
    """Recommendation-only classification result with citation audit status (CLS-3, CLS-5)."""

    output: ClassificationOutput | None
    verification_status: VerificationStatus
    recommendation_only: bool
    citation_valid: bool
    validation_errors: tuple[str, ...]
    agent_result: AgentResult[ClassificationOutput]


def validate_classification_citations(
    output: ClassificationOutput,
    *,
    available_evidence_ids: set[str],
    allowed_category_ids: set[str],
) -> tuple[bool, tuple[str, ...]]:
    """Enforce that every claim cites >= 1 real evidence ID and categories exist in config."""
    errors: list[str] = []
    if output.primary_category not in allowed_category_ids:
        errors.append(f"Unknown primary_category: {output.primary_category}")
    for sec in output.secondary_categories:
        if sec not in allowed_category_ids:
            errors.append(f"Unknown secondary_category: {sec}")
    if not output.claims:
        errors.append("At least one cited claim is required")
    for idx, claim in enumerate(output.claims):
        if not claim.evidence_ids:
            errors.append(f"Claim #{idx} has zero cited evidence IDs")
        unknown_ids = [eid for eid in claim.evidence_ids if eid not in available_evidence_ids]
        if unknown_ids:
            errors.append(f"Claim #{idx} cites unknown evidence IDs: {unknown_ids}")
    unknown_top = [eid for eid in output.evidence_ids if eid not in available_evidence_ids]
    if unknown_top:
        errors.append(f"Top-level evidence_ids contains unknown IDs: {unknown_top}")
    return (len(errors) == 0), tuple(errors)


class ClassificationAgent:
    """Recommends 1..N fraud categories backed by explicit evidence IDs (CLS-1..CLS-5)."""

    AGENT_NAME = "classification_agent"

    def __init__(
        self,
        *,
        llm_client: LLMClientProtocol,
        opa_guard: OPAToolGuard | None = None,
        kill_switch: KillSwitchProtocol | None = None,
        trace_logger: TraceLogger | None = None,
        prompt_registry: PromptRegistry | None = None,
        categories_path: str | Path | None = None,
    ) -> None:
        self.runtime = AgentRuntime(
            llm_client=llm_client,
            opa_guard=opa_guard,
            kill_switch=kill_switch or InMemoryKillSwitch(),
            trace_logger=trace_logger,
        )
        self.prompts = prompt_registry or PromptRegistry()
        self.categories_path = categories_path

    async def classify(self, inp: ClassificationInput) -> ClassificationResult:
        """Execute classification and return recommendation-only pending result (CLS-5)."""
        categories = load_fraud_categories(self.categories_path)
        allowed_ids = {c.id for c in categories}
        prompt = self.prompts.load("classification", "v1")

        user_payload = {
            **inp.model_dump(mode="json"),
            "allowed_categories": [{"id": c.id, "label": c.label} for c in categories],
        }
        cfg = AgentRunConfig(
            agent_name=self.AGENT_NAME,
            prompt_version=prompt.version,
            prompt_hash=prompt.prompt_hash,
            max_steps=3,
            timeout_seconds=30.0,
            zone="core",
        )

        agent_res = await self.runtime.run_structured(
            config=cfg,
            system_prompt=prompt.template_text,
            user_prompt=json.dumps(user_payload, ensure_ascii=False),
            output_schema=ClassificationOutput,
        )

        if agent_res.output is None:
            return ClassificationResult(
                output=None,
                verification_status=VerificationStatus.PENDING,
                recommendation_only=True,
                citation_valid=False,
                validation_errors=(agent_res.failure_reason or "classification_failed",),
                agent_result=agent_res,
            )

        ok, errs = validate_classification_citations(
            agent_res.output,
            available_evidence_ids=set(inp.available_evidence_ids),
            allowed_category_ids=allowed_ids,
        )
        if not ok:
            return ClassificationResult(
                output=None,
                verification_status=VerificationStatus.PENDING,
                recommendation_only=True,
                citation_valid=False,
                validation_errors=errs,
                agent_result=agent_res,
            )

        return ClassificationResult(
            output=agent_res.output,
            verification_status=VerificationStatus.PENDING,
            recommendation_only=True,
            citation_valid=True,
            validation_errors=(),
            agent_result=agent_res,
        )
