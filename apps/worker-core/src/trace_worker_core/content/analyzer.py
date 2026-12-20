"""Content & Kit Analysis orchestrator (M11: CNT-1..CNT-5, Appendix A C01-C11)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from trace_agents import LLMClientProtocol
from trace_worker_core.content.brand_check import (
    BrandConsistencyResult,
    check_brand_consistency,
)
from trace_worker_core.content.claims import ClaimDetectionResult, detect_claims
from trace_worker_core.content.fingerprints import (
    KitFingerprint,
    KnownFraudKitRecord,
    SimilarSiteMatch,
    compute_kit_fingerprint,
    find_similar_fraud_sites,
)


@dataclass(frozen=True)
class ContentAnalysisResult:
    claims: ClaimDetectionResult
    brand_check: BrandConsistencyResult
    fingerprint: KitFingerprint
    similar_sites: tuple[SimilarSiteMatch, ...]
    red_flags_triggered: tuple[str, ...]
    scoring_context: dict[str, Any]


async def analyze_content_and_kit(
    *,
    site_url: str,
    dom_html: str = "",
    visible_text: str = "",
    title: str = "",
    page_flags: dict[str, Any] | None = None,
    favicon_bytes: bytes | None = None,
    screenshot_bytes: bytes | None = None,
    js_blobs: list[bytes] | None = None,
    redirect_chain: list[dict[str, Any]] | None = None,
    known_fraud_sites: list[KnownFraudKitRecord] | None = None,
    reference_logos: dict[str, bytes] | None = None,
    llm_client: LLMClientProtocol | None = None,
    vlm_client: LLMClientProtocol | None = None,
    tei_url: str | None = None,
    similarity_threshold: float = 0.72,
) -> ContentAnalysisResult:
    """Run full M11 Content & Kit analysis and emit scoring context (C01-C11)."""
    claims = await detect_claims(
        visible_text=visible_text,
        dom_html=dom_html,
        title=title,
        page_flags=page_flags,
        llm_client=llm_client,
    )
    brand_res = await check_brand_consistency(
        site_url=site_url,
        dom_html=dom_html,
        visible_text=visible_text,
        title=title,
        claimed_entity=claims.claimed_entity,
        claimed_brand_category=claims.claimed_brand_category,
        screenshot_bytes=screenshot_bytes,
        reference_logos=reference_logos,
        vlm_client=vlm_client,
    )
    fp = await compute_kit_fingerprint(
        dom_html=dom_html,
        visible_text=visible_text,
        favicon_bytes=favicon_bytes,
        screenshot_bytes=screenshot_bytes,
        js_blobs=js_blobs,
        tei_url=tei_url,
    )
    similar = (
        find_similar_fraud_sites(fp, known_fraud_sites, threshold=similarity_threshold)
        if known_fraud_sites
        else []
    )

    suspicious_redirects = len(redirect_chain or []) > 2
    matches_known = bool(similar)
    fake_institutional = bool(
        claims.fake_govt_or_institutional_identity or brand_res.fake_institutional_identity
    )

    ctx: dict[str, Any] = {
        "analyzed": True,
        "claimed_entity": brand_res.matched_brand or claims.claimed_entity,
        "claimed_entity_known": bool(brand_res.matched_brand or claims.claimed_entity),
        "category_known": bool(brand_res.brand_category),
        "misleading_claims": claims.misleading_claims,
        "fake_govt_or_institutional_identity": fake_institutional,
        "unrealistic_offers": claims.unrealistic_offers,
        "urgent_demands": claims.urgent_demands,
        "sensitive_data_requested": claims.sensitive_data_requested,
        "fake_support_contact": claims.fake_support_contact,
        "credential_harvesting": claims.credential_harvesting,
        "branding_domain_inconsistent": brand_res.branding_domain_inconsistent,
        "suspicious_redirects": suspicious_redirects,
        "high_risk_keywords": claims.high_risk_keywords,
        "matches_known_fraud_site": matches_known,
        "matched_claims": list(claims.matched_claims),
    }

    triggered: list[str] = []
    for fid, flag in (
        ("C01", claims.misleading_claims),
        ("C02", fake_institutional),
        ("C03", claims.unrealistic_offers),
        ("C04", claims.urgent_demands),
        ("C05", claims.sensitive_data_requested),
        ("C06", claims.fake_support_contact),
        ("C07", claims.credential_harvesting),
        ("C08", brand_res.branding_domain_inconsistent),
        ("C09", suspicious_redirects),
        ("C10", claims.high_risk_keywords),
        ("C11", matches_known),
    ):
        if flag:
            triggered.append(fid)

    return ContentAnalysisResult(
        claims=claims,
        brand_check=brand_res,
        fingerprint=fp,
        similar_sites=tuple(similar),
        red_flags_triggered=tuple(triggered),
        scoring_context=ctx,
    )
