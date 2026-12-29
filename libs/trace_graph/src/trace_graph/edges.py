"""Exact & weak edge extraction with CDN / shared-hosting noise control (INF-1, INF-2, INF-4)."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from trace_graph.models import (
    EdgeStrength,
    EdgeType,
    GraphEdgeCandidate,
    IndicatorSignalBundle,
)

# Public CDN / Cloud shared-IP prefixes (suppressed unless corroborated per INF-4)
_CDN_IPV4_PREFIXES: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("104.16.0.0/12"),
    ipaddress.IPv4Network("172.64.0.0/13"),
    ipaddress.IPv4Network("1.1.1.0/24"),
    ipaddress.IPv4Network("13.232.0.0/14"),
    ipaddress.IPv4Network("151.101.0.0/16"),  # Fastly
    ipaddress.IPv4Network("23.192.0.0/11"),  # Akamai
)

_KNOWN_CDN_NAMES = frozenset({"cloudflare", "cloudfront", "akamai", "fastly", "azure_frontdoor"})
_REDACTED_REGISTRANT_MARKERS = (
    "redacted for privacy",
    "data redacted",
    "privacy protect",
    "whoisguard",
    "domains by proxy",
    "withheld for privacy",
    "not disclosed",
    "statutory masking",
    "contact privacy",
    "perfect privacy",
)

_EDGE_SOURCE_BY_TYPE: dict[EdgeType, str] = {
    EdgeType.SHARED_IP: "enrichment:dns",
    EdgeType.HISTORICAL_IP: "enrichment:historical_dns",
    EdgeType.SHARED_NS: "enrichment:dns",
    EdgeType.SHARED_CERT_SAN: "enrichment:tls",
    EdgeType.SHARED_REGISTRANT_PATTERN: "enrichment:rdap",
    EdgeType.SHARED_GATEWAY_MERCHANT_ID: "payment_intel:gateway",
    EdgeType.SHARED_VPA: "payment_intel:vpa",
    EdgeType.REDIRECT_CHAIN: "capture:redirect_chain",
    EdgeType.PAGE_REFERENCE: "capture:dom_references",
    EdgeType.FAVICON_MMH3: "kit:favicon_mmh3",
    EdgeType.DOM_SIMHASH: "kit:dom_simhash",
    EdgeType.SCREENSHOT_PHASH: "kit:screenshot_phash",
    EdgeType.PGVECTOR_CONTENT_SIMILARITY: "kit:pgvector_embedding",
}


def _is_redacted_registrant(value: str | None) -> bool:
    if not value or not value.strip():
        return True
    low = value.strip().lower()
    return any(marker in low for marker in _REDACTED_REGISTRANT_MARKERS)


@dataclass(frozen=True)
class EdgeExtractionReport:
    edges: tuple[GraphEdgeCandidate, ...]
    suppressed_cdn_ip_edges: int


def _hex_hamming_similarity(hex_a: str | None, hex_b: str | None) -> float:
    if not hex_a or not hex_b or len(hex_a) != len(hex_b):
        return 0.0
    try:
        xor = int(hex_a, 16) ^ int(hex_b, 16)
    except ValueError:
        return 0.0
    return 1.0 - (xor.bit_count() / (len(hex_a) * 4))


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (na * nb)))


def is_cdn_or_shared_ip(
    ip_str: str,
    bundle_a: IndicatorSignalBundle,
    bundle_b: IndicatorSignalBundle,
    *,
    ip_degree: int = 1,
    high_degree_ip_threshold: int = 20,
) -> bool:
    """Detect whether an IP belongs to a CDN/shared-hosting infrastructure (INF-4)."""
    if ip_degree >= high_degree_ip_threshold:
        return True
    cdn_a = {c.lower() for c in bundle_a.cdn_providers}
    cdn_b = {c.lower() for c in bundle_b.cdn_providers}
    if (cdn_a | cdn_b) & _KNOWN_CDN_NAMES:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _CDN_IPV4_PREFIXES)
    return False


def _canonical_host_set(bundle: IndicatorSignalBundle) -> set[str]:
    out = {bundle.canonical_value.lower()}
    host = (urlsplit(bundle.canonical_value).hostname or "").lower()
    if host:
        out.add(host)
    return out


def _make_edge(
    a: IndicatorSignalBundle,
    b: IndicatorSignalBundle,
    etype: EdgeType,
    strength: EdgeStrength,
    weight: float,
    ev_detail: dict[str, Any],
) -> GraphEdgeCandidate:
    return GraphEdgeCandidate(
        src_indicator_id=a.indicator_id,
        dst_indicator_id=b.indicator_id,
        edge_type=etype,
        strength=strength,
        weight=round(weight, 4),
        corroborated=False,
        evidence={
            "source": _EDGE_SOURCE_BY_TYPE[etype],
            **ev_detail,
            "src_evidence_ids": a.evidence_ids[:3],
            "dst_evidence_ids": b.evidence_ids[:3],
        },
    )


def extract_infrastructure_edges(
    bundles: list[IndicatorSignalBundle],
    *,
    high_degree_ip_threshold: int = 20,
    simhash_threshold: float = 0.80,
    phash_threshold: float = 0.82,
    embedding_threshold: float = 0.82,
) -> EdgeExtractionReport:
    """Extract typed exact & weak/similarity edges with CDN noise control (INF-1, INF-4)."""
    ip_counts: Counter[str] = Counter()
    for b in bundles:
        for ip in set(b.ips):
            ip_counts[ip] += 1

    all_edges: list[GraphEdgeCandidate] = []
    suppressed_cdn = 0

    for i in range(len(bundles)):
        a = bundles[i]
        hosts_a = _canonical_host_set(a)
        for j in range(i + 1, len(bundles)):
            b = bundles[j]
            hosts_b = _canonical_host_set(b)
            pair_non_ip_edges: list[GraphEdgeCandidate] = []

            # 1. Exact non-IP infrastructure & payment links (INF-1)
            _COMMODITY_NS_SUFFIXES = (
                "cloudflare.com",
                "domaincontrol.com",
                "awsdns-",
                "googledomains.com",
                "registrar-servers.com",
                "parking.com",
                "bigrock.in",
                "godaddy.com",
                "bluehost.com",
                "hostgator.com",
                "azure-dns.",
                "ns.google.",
            )
            shared_ns = sorted(
                ns
                for ns in (set(a.nameservers) & set(b.nameservers))
                if not any(suf in ns.lower() for suf in _COMMODITY_NS_SUFFIXES)
            )
            if shared_ns:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SHARED_NS,
                        EdgeStrength.EXACT,
                        0.90,
                        {"nameservers": shared_ns},
                    )
                )

            shared_cert = sorted(
                set(a.cert_fingerprints_or_sans) & set(b.cert_fingerprints_or_sans)
            )
            if shared_cert:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SHARED_CERT_SAN,
                        EdgeStrength.EXACT,
                        0.95,
                        {"certs_or_sans": shared_cert},
                    )
                )

            if (
                not _is_redacted_registrant(a.registrant_pattern)
                and not _is_redacted_registrant(b.registrant_pattern)
                and a.registrant_pattern is not None
                and b.registrant_pattern is not None
                and a.registrant_pattern.strip().lower() == b.registrant_pattern.strip().lower()
            ):
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SHARED_REGISTRANT_PATTERN,
                        EdgeStrength.EXACT,
                        0.85,
                        {"registrant_pattern": a.registrant_pattern},
                    )
                )

            shared_mids = sorted(set(a.gateway_merchant_ids) & set(b.gateway_merchant_ids))
            if shared_mids:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SHARED_GATEWAY_MERCHANT_ID,
                        EdgeStrength.EXACT,
                        1.0,
                        {"merchant_ids": shared_mids},
                    )
                )

            shared_vpas = sorted(set(a.vpas) & set(b.vpas))
            if shared_vpas:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SHARED_VPA,
                        EdgeStrength.EXACT,
                        1.0,
                        {"vpas": shared_vpas},
                    )
                )

            redir_match = (set(t.lower() for t in a.redirect_targets) & hosts_b) or (
                set(t.lower() for t in b.redirect_targets) & hosts_a
            )
            if redir_match:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.REDIRECT_CHAIN,
                        EdgeStrength.EXACT,
                        0.95,
                        {"redirect_targets": sorted(redir_match)},
                    )
                )

            ref_match = (set(r.lower() for r in a.page_references) & hosts_b) or (
                set(r.lower() for r in b.page_references) & hosts_a
            )
            if ref_match:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.PAGE_REFERENCE,
                        EdgeStrength.EXACT,
                        0.85,
                        {"page_references": sorted(ref_match)},
                    )
                )

            # 2. Weak / similarity kit & embedding edges (INF-1)
            if (
                a.favicon_mmh3 is not None
                and b.favicon_mmh3 is not None
                and a.favicon_mmh3 == b.favicon_mmh3
            ):
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.FAVICON_MMH3,
                        EdgeStrength.SIMILARITY,
                        0.75,
                        {"favicon_mmh3": a.favicon_mmh3},
                    )
                )

            dom_sim = _hex_hamming_similarity(a.dom_simhash, b.dom_simhash)
            if dom_sim >= simhash_threshold:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.DOM_SIMHASH,
                        EdgeStrength.SIMILARITY,
                        dom_sim,
                        {"similarity": round(dom_sim, 4)},
                    )
                )

            phash_sim = _hex_hamming_similarity(a.screenshot_phash, b.screenshot_phash)
            if phash_sim >= phash_threshold:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.SCREENSHOT_PHASH,
                        EdgeStrength.SIMILARITY,
                        phash_sim,
                        {"similarity": round(phash_sim, 4)},
                    )
                )

            emb_sim = _cosine_similarity(a.text_embedding, b.text_embedding)
            if emb_sim >= embedding_threshold:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.PGVECTOR_CONTENT_SIMILARITY,
                        EdgeStrength.SIMILARITY,
                        emb_sim,
                        {"cosine_similarity": round(emb_sim, 4)},
                    )
                )

            # 2.5 Historical IP relationship (B(m): weak unless corroborated)
            shared_hist_ips = sorted(
                (set(a.historical_ips) & set(b.historical_ips))
                | (set(a.historical_ips) & set(b.ips))
                | (set(a.ips) & set(b.historical_ips))
            )
            non_cdn_hist_ips = [
                ip
                for ip in shared_hist_ips
                if not is_cdn_or_shared_ip(
                    ip,
                    a,
                    b,
                    ip_degree=ip_counts.get(ip, 1),
                    high_degree_ip_threshold=high_degree_ip_threshold,
                )
            ]
            if non_cdn_hist_ips:
                pair_non_ip_edges.append(
                    _make_edge(
                        a,
                        b,
                        EdgeType.HISTORICAL_IP,
                        EdgeStrength.WEAK,
                        0.65,
                        {"historical_ips": non_cdn_hist_ips},
                    )
                )

            all_edges.extend(pair_non_ip_edges)

            # 3. Shared IP edge with INF-4 CDN/shared-hosting noise suppression
            shared_ips = sorted(set(a.ips) & set(b.ips))
            if shared_ips:
                non_noisy_ips: list[str] = []
                noisy_ips: list[str] = []
                for ip in shared_ips:
                    if is_cdn_or_shared_ip(
                        ip,
                        a,
                        b,
                        ip_degree=ip_counts[ip],
                        high_degree_ip_threshold=high_degree_ip_threshold,
                    ):
                        noisy_ips.append(ip)
                    else:
                        non_noisy_ips.append(ip)

                has_corroboration = len(pair_non_ip_edges) > 0
                if non_noisy_ips or has_corroboration:
                    all_edges.append(
                        GraphEdgeCandidate(
                            src_indicator_id=a.indicator_id,
                            dst_indicator_id=b.indicator_id,
                            edge_type=EdgeType.SHARED_IP,
                            strength=EdgeStrength.EXACT,
                            weight=0.90 if non_noisy_ips else 0.70,
                            corroborated=has_corroboration,
                            evidence={
                                "source": _EDGE_SOURCE_BY_TYPE[EdgeType.SHARED_IP],
                                "ips": non_noisy_ips or noisy_ips,
                                "cdn_corroborated": bool(not non_noisy_ips and has_corroboration),
                                "src_evidence_ids": a.evidence_ids[:3],
                                "dst_evidence_ids": b.evidence_ids[:3],
                            },
                        )
                    )
                else:
                    suppressed_cdn += 1

    return EdgeExtractionReport(edges=tuple(all_edges), suppressed_cdn_ip_edges=suppressed_cdn)
