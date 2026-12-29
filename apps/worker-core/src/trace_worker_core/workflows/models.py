"""Temporal workflow data contracts (PRD Sec 8.2, W1-W3, MON-2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class IndicatorWorkflowInput:
    indicator_id: str
    url_or_value: str
    indicator_type: str = "url"
    provenance: str = "batch"  # batch | manual | monitor
    egress_profile: str = "in-mobile"
    wait_for_human_verification: bool = True
    whitelist_override: bool = False
    unit: str = "hq"
    district: str = "statewide"
    operation_id: str | None = None


@dataclass
class HumanVerificationSignal:
    verifier_id: str
    decision: str  # confirmed | rejected | requires_further_examination | benign_false_positive
    final_category: str | None = None
    confirmed_flags: list[str] = field(default_factory=list)
    rejected_flags: list[str] = field(default_factory=list)
    remarks: str = ""


@dataclass
class RegistryResolution:
    indicator_id: str
    canonical_value: str
    registry_status: str
    is_whitelisted: bool
    prior_observations: int = 0


@dataclass
class CaptureOutcome:
    success: bool
    final_url: str
    http_status: int | None
    failure_code: str | None = None
    dom_html: str = ""
    visible_text: str = ""
    title: str = ""
    page_flags: dict[str, Any] = field(default_factory=dict)
    images_b64: list[str] = field(default_factory=list)
    favicon_b64: str | None = None
    js_blobs_b64: list[str] = field(default_factory=list)
    har_entries: list[dict[str, Any]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    redirect_targets: list[str] = field(default_factory=list)
    page_references: list[str] = field(default_factory=list)


@dataclass
class EnrichmentOutcome:
    domain: str
    ips: list[str] = field(default_factory=list)
    historical_ips: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    cdn_providers: list[str] = field(default_factory=list)
    cert_sans: list[str] = field(default_factory=list)
    registrant_pattern: str | None = None
    created_at: str | None = None
    expiration_date: str | None = None
    domain_status: list[str] = field(default_factory=list)
    registrar_abuse_email: str | None = None
    whois_privacy_or_unavailable: bool = False
    tls_suspicious: bool = False
    lookalike_checked: bool = True
    is_lookalike: bool = False
    matched_brand: str | None = None
    brand_category: str | None = None
    hosting_provider: str = ""
    hosting_asn: str = ""
    registrar: str = ""
    tls_issuer: str = ""
    tls_valid_until: str | None = None
    tls_fingerprint: str = ""
    dns_records: dict[str, list[str]] = field(default_factory=dict)
    dns_checked: bool = True
    tls_checked: bool = True
    rdap_checked: bool = True


@dataclass
class ThreatIntelOutcome:
    checked: bool = True
    matched: bool = False
    sources: list[str] = field(default_factory=list)
    blacklist_status: str = "not_found"


@dataclass
class PaymentOutcome:
    modes: list[str] = field(default_factory=list)
    vpas: list[str] = field(default_factory=list)
    bank_accounts: list[str] = field(default_factory=list)
    crypto_addresses: list[str] = field(default_factory=list)
    merchant_ids: list[str] = field(default_factory=list)
    red_flags: list[str] = field(default_factory=list)
    scoring_context: dict[str, Any] = field(default_factory=dict)
    promoted_indicators: list[dict[str, str]] = field(default_factory=list)


@dataclass
class ContentKitOutcome:
    claimed_entity: str | None = None
    favicon_mmh3: int | None = None
    dom_simhash: str | None = None
    screenshot_phash: str | None = None
    text_embedding: list[float] = field(default_factory=list)
    red_flags: list[str] = field(default_factory=list)
    scoring_context: dict[str, Any] = field(default_factory=dict)
    similar_sites: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class GraphUpdateOutcome:
    edges_created: int = 0
    suppressed_cdn_edges: int = 0
    cluster_id: str | None = None
    cluster_size: int = 1
    cluster_members: list[str] = field(default_factory=list)


@dataclass
class ClassificationSummary:
    primary_category: str = "other_cyber_fraud"
    secondary_categories: list[str] = field(default_factory=list)
    confidence: float = 0.0
    rationale: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    recommendation_only: bool = True
    website_type: str = ""
    fraud_type: str = ""
    mode: str = "unknown"  # llm | mock_fixture | deterministic_fallback | unavailable
    model_version: str | None = None


@dataclass
class ScoreSummary:
    ruleset_version: str
    payment_percentage: float
    overall_percentage: float
    final_level: str
    status: str
    recommended_action: str
    notice_blocked: bool
    triggered_flags: list[str] = field(default_factory=list)
    input_snapshot: dict[str, Any] = field(default_factory=dict)
    raw_percentage: float = 0.0
    payment_raw_percentage: float = 0.0
    overrides_applied: list[str] = field(default_factory=list)
    snapshot_sha256: str = ""


@dataclass
class NoticeWorkflowInput:
    indicator_id: str
    fraud_category: str
    final_level: str
    verifier_id: str | None = None


@dataclass
class NoticeWorkflowResult:
    indicator_id: str
    status: str
    draft_created: bool


@dataclass
class IndicatorWorkflowResult:
    indicator_id: str
    provenance: str
    status: str
    final_level: str
    recommended_action: str
    cluster_id: str | None = None
    cluster_members: list[str] = field(default_factory=list)
    monitor_tier: str | None = None
    notice_started: bool = False
    assessment: dict[str, Any] = field(default_factory=dict)


@dataclass
class BatchIngestInput:
    batch_id: str
    indicators: list[IndicatorWorkflowInput] = field(default_factory=list)


@dataclass
class BatchIngestResult:
    batch_id: str
    total_indicators: int
    succeeded: int
    failed: int
    indicator_results: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MonitorPlannerResult:
    checked_jobs: int
    alerts_created: int
    alert_ids: list[str] = field(default_factory=list)
