"""TRACE Content & Kit Analysis package (M11: CNT-1..CNT-5)."""

from trace_worker_core.content.analyzer import ContentAnalysisResult, analyze_content_and_kit
from trace_worker_core.content.brand_check import (
    BrandConsistencyResult,
    check_brand_consistency,
    compute_image_similarity,
    load_watchlist_brands,
)
from trace_worker_core.content.claims import ClaimDetectionResult, detect_claims
from trace_worker_core.content.fingerprints import (
    KitFingerprint,
    KnownFraudKitRecord,
    SimilarSiteMatch,
    compute_dom_simhash,
    compute_favicon_mmh3,
    compute_kit_fingerprint,
    compute_screenshot_hashes,
    deterministic_fallback_embedding,
    embed_text_bge_m3,
    find_similar_fraud_sites,
    pgvector_nearest_neighbors,
)

__all__ = [
    "BrandConsistencyResult",
    "ClaimDetectionResult",
    "ContentAnalysisResult",
    "KitFingerprint",
    "KnownFraudKitRecord",
    "SimilarSiteMatch",
    "analyze_content_and_kit",
    "check_brand_consistency",
    "compute_dom_simhash",
    "compute_favicon_mmh3",
    "compute_image_similarity",
    "compute_kit_fingerprint",
    "compute_screenshot_hashes",
    "detect_claims",
    "deterministic_fallback_embedding",
    "embed_text_bge_m3",
    "find_similar_fraud_sites",
    "load_watchlist_brands",
    "pgvector_nearest_neighbors",
]
