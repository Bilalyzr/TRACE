"""Extraction/Attribution Agent, Span-Grounding Validator (EXT-5), and Merge Policy (EXT-6)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from trace_agents.ner import GLiNERAdapter, NEREntity
from trace_agents.prompt_registry import PromptRegistry
from trace_agents.runtime import AgentResult, AgentRunConfig, AgentRuntime
from trace_domain import IndicatorType, MentionRole
from trace_extract import ExtractedIndicator, canonicalize_indicator, extract_indicators


class AttributedMention(BaseModel):
    """Single LLM-attributed mention matching extraction_attribution.v1.schema.json."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1)
    type: IndicatorType
    role: MentionRole
    span_start: int = Field(ge=0)
    span_end: int = Field(ge=0)
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=1)

    @model_validator(mode="after")
    def _check_span_order(self) -> AttributedMention:
        if self.span_end < self.span_start:
            raise ValueError("span_end must be >= span_start")
        return self


class AttributionOutput(BaseModel):
    """Structured constrained-JSON output from the Extraction/Attribution agent."""

    model_config = ConfigDict(extra="forbid")

    mentions: list[AttributedMention] = Field(default_factory=list)


@dataclass(frozen=True)
class MergedMention:
    """Merged deterministic + GLiNER + LLM attribution ready for Core Zone persistence."""

    value: str
    canonical_value: str
    indicator_type: IndicatorType
    role: MentionRole
    span_start: int
    span_end: int
    confidence: float
    confidence_tier: str  # high | medium | review_required
    needs_review: bool
    is_victim_pii: bool
    promote_to_indicator: bool
    source: str  # deterministic+llm | llm_only | deterministic_only | conflict
    rationale: str
    disagreement_reason: str | None = None


@dataclass(frozen=True)
class ExtractionAttributionResult:
    """Complete pipeline output including grounded mentions and rejected hallucinations."""

    normalized_text: str
    language: str
    deterministic_hits: tuple[ExtractedIndicator, ...]
    gliner_hits: tuple[NEREntity, ...]
    merged_mentions: tuple[MergedMention, ...]
    rejected_hallucinations: tuple[AttributedMention, ...]
    agent_result: AgentResult[AttributionOutput]


def validate_span_grounding(
    mention: AttributedMention, source_text: str
) -> AttributedMention | None:
    """Verify mention.value exists as a verbatim substring in source_text (EXT-5).

    Rejects any hallucinated output immediately by returning None.
    """
    if not mention.value or mention.value not in source_text:
        return None

    if source_text[mention.span_start : mention.span_end] == mention.value:
        return mention

    idx = source_text.find(mention.value)
    if idx < 0:
        return None
    return mention.model_copy(update={"span_start": idx, "span_end": idx + len(mention.value)})


def _canonical_or_fallback(itype: IndicatorType, raw_val: str) -> str:
    canon = canonicalize_indicator(itype, raw_val)
    if canon is not None:
        return canon
    return raw_val.strip().lower()


def merge_attributions(
    *,
    source_text: str,
    deterministic_hits: tuple[ExtractedIndicator, ...],
    llm_mentions: list[AttributedMention],
) -> tuple[tuple[MergedMention, ...], tuple[AttributedMention, ...]]:
    """Apply EXT-5 span grounding, EXT-6 merge policy, and EXT-7 victim PII segregation."""
    grounded: list[AttributedMention] = []
    rejected: list[AttributedMention] = []

    for m in llm_mentions:
        checked = validate_span_grounding(m, source_text)
        if checked is None:
            rejected.append(m)
        else:
            grounded.append(checked)

    det_by_canon: dict[tuple[IndicatorType, str], ExtractedIndicator] = {}
    det_by_value: dict[str, list[ExtractedIndicator]] = {}
    for det in deterministic_hits:
        det_by_canon.setdefault((det.indicator_type, det.canonical_value), det)
        det_by_value.setdefault(det.canonical_value, []).append(det)

    merged: list[MergedMention] = []
    matched_det_keys: set[tuple[IndicatorType, str]] = set()

    for m in grounded:
        canon = _canonical_or_fallback(m.type, m.value)
        is_victim = m.role == MentionRole.VICTIM
        # EXT-7: Victim-attributed identifiers NEVER enter the indicator registry
        promote = (not is_victim) and m.role in (
            MentionRole.SUSPECT,
            MentionRole.IMPERSONATED_BRAND,
        )

        det_match = det_by_canon.get((m.type, canon)) or (det_by_value.get(canon, [None])[0])
        if det_match is not None:
            matched_det_keys.add((det_match.indicator_type, det_match.canonical_value))
            if det_match.indicator_type == m.type:
                merged.append(
                    MergedMention(
                        value=m.value,
                        canonical_value=canon,
                        indicator_type=m.type,
                        role=m.role,
                        span_start=m.span_start,
                        span_end=m.span_end,
                        confidence=max(m.confidence, 0.9),
                        confidence_tier="high",
                        needs_review=(m.role == MentionRole.UNKNOWN),
                        is_victim_pii=is_victim,
                        promote_to_indicator=promote,
                        source="deterministic+llm",
                        rationale=m.rationale,
                    )
                )
            else:
                merged.append(
                    MergedMention(
                        value=m.value,
                        canonical_value=canon,
                        indicator_type=det_match.indicator_type,
                        role=m.role,
                        span_start=m.span_start,
                        span_end=m.span_end,
                        confidence=min(m.confidence, 0.6),
                        confidence_tier="review_required",
                        needs_review=True,
                        is_victim_pii=is_victim,
                        promote_to_indicator=False,
                        source="conflict",
                        rationale=m.rationale,
                        disagreement_reason=(
                            f"Type conflict: deterministic={det_match.indicator_type.value}, "
                            f"llm={m.type.value}"
                        ),
                    )
                )
        else:
            # LLM-only (span-grounded) -> medium confidence, pending review (EXT-6)
            merged.append(
                MergedMention(
                    value=m.value,
                    canonical_value=canon,
                    indicator_type=m.type,
                    role=m.role,
                    span_start=m.span_start,
                    span_end=m.span_end,
                    confidence=min(m.confidence, 0.79),
                    confidence_tier="medium",
                    needs_review=True,
                    is_victim_pii=is_victim,
                    promote_to_indicator=promote,
                    source="llm_only",
                    rationale=m.rationale,
                )
            )

    # Include any deterministic hits that the LLM did not emit; keep unattributed
    # free-text hits out of the suspect registry until explicit suspect attribution.
    for det in deterministic_hits:
        if (det.indicator_type, det.canonical_value) in matched_det_keys:
            continue
        if (
            det.span_start is not None
            and det.span_end is not None
            and source_text[det.span_start : det.span_end] == det.raw_value
        ):
            span_start, span_end = det.span_start, det.span_end
        else:
            idx = source_text.find(det.raw_value)
            span_start = idx if idx >= 0 else 0
            span_end = (idx + len(det.raw_value)) if idx >= 0 else 0
        merged.append(
            MergedMention(
                value=det.raw_value,
                canonical_value=det.canonical_value,
                indicator_type=det.indicator_type,
                role=MentionRole.UNKNOWN,
                span_start=span_start,
                span_end=span_end,
                confidence=0.5,
                confidence_tier="review_required",
                needs_review=True,
                is_victim_pii=False,
                promote_to_indicator=False,
                source="deterministic_only",
                rationale=(
                    "Deterministic extractor match pending explicit suspect/victim attribution"
                ),
            )
        )

    return tuple(merged), tuple(rejected)


class ExtractionAttributionAgent:
    """Runs deterministic extraction + GLiNER NER + tool-free constrained LLM attribution."""

    AGENT_NAME = "extraction_attribution_agent"

    def __init__(
        self,
        *,
        runtime: AgentRuntime,
        ner_adapter: GLiNERAdapter | None = None,
        prompt_registry: PromptRegistry | None = None,
        prompt_version: str = "v1",
    ) -> None:
        self.runtime = runtime
        self.ner_adapter = ner_adapter or GLiNERAdapter()
        self.prompt_registry = prompt_registry or PromptRegistry()
        self.prompt_version = prompt_version

    async def run(
        self,
        *,
        narrative: str,
        suspect_details: str = "",
        timeout_seconds: float = 20.0,
    ) -> ExtractionAttributionResult:
        combined_raw = f"{narrative}\n{suspect_details}".strip() if suspect_details else narrative
        det_result = extract_indicators(combined_raw, include_tanglish=False)
        norm_text = det_result.normalized_text
        gliner_hits = tuple(self.ner_adapter.extract_entities(norm_text))

        prompt_tpl = self.prompt_registry.load("extraction_attribution", self.prompt_version)
        prompt_payload: dict[str, Any] = {
            "normalized_text": norm_text,
            "language": det_result.language,
            "deterministic_hits": [
                {
                    "raw_value": d.raw_value,
                    "type": d.indicator_type.value,
                    "canonical_value": d.canonical_value,
                }
                for d in det_result.indicators
            ],
            "gliner_hits": [
                {
                    "text": g.text,
                    "label": g.label,
                    "start": g.start,
                    "end": g.end,
                    "score": g.score,
                }
                for g in gliner_hits
            ],
        }

        cfg = AgentRunConfig(
            agent_name=self.AGENT_NAME,
            prompt_version=prompt_tpl.version,
            prompt_hash=prompt_tpl.prompt_hash,
            max_steps=1,
            timeout_seconds=timeout_seconds,
        )
        agent_res = await self.runtime.run_structured(
            config=cfg,
            system_prompt=prompt_tpl.template_text,
            user_prompt=json.dumps(prompt_payload, ensure_ascii=False),
            output_schema=AttributionOutput,
            tools=None,
            tool_plan=None,
        )

        llm_mentions = agent_res.output.mentions if agent_res.output is not None else []
        merged, rejected = merge_attributions(
            source_text=norm_text,
            deterministic_hits=det_result.indicators,
            llm_mentions=llm_mentions,
        )

        return ExtractionAttributionResult(
            normalized_text=norm_text,
            language=det_result.language,
            deterministic_hits=det_result.indicators,
            gliner_hits=gliner_hits,
            merged_mentions=merged,
            rejected_hallucinations=rejected,
            agent_result=agent_res,
        )
