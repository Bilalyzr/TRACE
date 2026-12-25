"""Pydantic v2 contracts and enums for infrastructure correlation & clustering (INF-1..INF-6)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EdgeStrength(StrEnum):
    """Confidence tier of an infrastructure correlation edge (INF-2)."""

    EXACT = "exact"
    WEAK = "weak"
    SIMILARITY = "similarity"


class EdgeType(StrEnum):
    """Typed infrastructure correlation edges (PRD M15: INF-1)."""

    SHARED_IP = "shared_ip"
    HISTORICAL_IP = "historical_ip"
    SHARED_NS = "shared_ns"
    SHARED_CERT_SAN = "shared_cert_san"
    SHARED_REGISTRANT_PATTERN = "shared_registrant_pattern"
    SHARED_GATEWAY_MERCHANT_ID = "shared_gateway_merchant_id"
    SHARED_VPA = "shared_vpa"
    REDIRECT_CHAIN = "redirect_chain"
    PAGE_REFERENCE = "page_reference"
    FAVICON_MMH3 = "favicon_mmh3"
    DOM_SIMHASH = "dom_simhash"
    SCREENSHOT_PHASH = "screenshot_phash"
    PGVECTOR_CONTENT_SIMILARITY = "pgvector_content_similarity"


EXACT_EDGE_TYPES = frozenset(
    {
        EdgeType.SHARED_IP,
        EdgeType.SHARED_NS,
        EdgeType.SHARED_CERT_SAN,
        EdgeType.SHARED_REGISTRANT_PATTERN,
        EdgeType.SHARED_GATEWAY_MERCHANT_ID,
        EdgeType.SHARED_VPA,
        EdgeType.REDIRECT_CHAIN,
        EdgeType.PAGE_REFERENCE,
    }
)


class IndicatorSignalBundle(BaseModel):
    """Aggregated enrichment, payment, and kit signals for edge extraction."""

    model_config = ConfigDict(extra="forbid")

    indicator_id: str
    canonical_value: str
    indicator_type: str = "url"
    primary_category: str = "other_cyber_fraud"
    ips: list[str] = Field(default_factory=list)
    historical_ips: list[str] = Field(default_factory=list)
    cdn_providers: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    cert_fingerprints_or_sans: list[str] = Field(default_factory=list)
    registrant_pattern: str | None = None
    gateway_merchant_ids: list[str] = Field(default_factory=list)
    vpas: list[str] = Field(default_factory=list)
    redirect_targets: list[str] = Field(default_factory=list)
    page_references: list[str] = Field(default_factory=list)
    favicon_mmh3: int | None = None
    dom_simhash: str | None = None
    screenshot_phash: str | None = None
    text_embedding: list[float] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class GraphEdgeCandidate(BaseModel):
    """Extracted correlation edge with strength and structured evidence metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_indicator_id: str
    dst_indicator_id: str
    edge_type: EdgeType
    strength: EdgeStrength
    weight: float = Field(ge=0.0, le=1.0)
    corroborated: bool = False
    evidence: dict[str, Any] = Field(default_factory=dict)


class ClusterSummary(BaseModel):
    """Computed infrastructure cluster summary (INF-3)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cluster_id: str
    label: str
    primary_category: str
    member_ids: tuple[str, ...]
    size: int = Field(ge=1)
    strong_edge_count: int = Field(ge=0)
    weak_edge_count: int = Field(ge=0)
    dominant_signals: tuple[str, ...]
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
