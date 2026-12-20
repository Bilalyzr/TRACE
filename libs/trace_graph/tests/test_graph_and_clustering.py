"""Unit tests for infrastructure edges, CDN noise control, clustering, and Cytoscape API."""

from __future__ import annotations

from trace_graph import (
    EdgeStrength,
    EdgeType,
    IndicatorSignalBundle,
    build_cytoscape_neighborhood,
    compute_incremental_clusters,
    extract_infrastructure_edges,
)


def test_cdn_noise_control_suppresses_uncorroborated_ip_and_clusters_cluster14() -> None:
    # Two unrelated domains on Cloudflare IP 104.16.10.5 with NO other shared signal -> SUPPRESSED
    cf_a = IndicatorSignalBundle(
        indicator_id="cf-1",
        canonical_value="https://innocent-shop.example.invalid",
        ips=["104.16.10.5"],
        cdn_providers=["cloudflare"],
    )
    cf_b = IndicatorSignalBundle(
        indicator_id="cf-2",
        canonical_value="https://blog-portal.example.invalid",
        ips=["104.16.10.5"],
        cdn_providers=["cloudflare"],
    )
    rep_suppressed = extract_infrastructure_edges([cf_a, cf_b])
    assert rep_suppressed.suppressed_cdn_ip_edges == 1
    assert rep_suppressed.edges == ()

    # Corroborated CDN IP + shared VPA -> KEPT as corroborated exact edge
    cf_corr = IndicatorSignalBundle(
        indicator_id="cf-3",
        canonical_value="https://scam-mirror.example.invalid",
        ips=["104.16.10.5"],
        cdn_providers=["cloudflare"],
        vpas=["mule99@okicici"],
    )
    cf_a_vpa = cf_a.model_copy(update={"vpas": ["mule99@okicici"]})
    rep_kept = extract_infrastructure_edges([cf_a_vpa, cf_corr])
    assert any(e.edge_type == EdgeType.SHARED_IP and e.corroborated is True for e in rep_kept.edges)

    # Three linked sites (14-cluster-a/b/c) sharing favicon, merchant ID, VPA, and private infra
    b_a = IndicatorSignalBundle(
        indicator_id="14a",
        canonical_value="http://14-cluster-a.invalid",
        gateway_merchant_ids=["MERCH_TRACE_LAB_88421"],
        vpas=["apexcollect99@ybl"],
        favicon_mmh3=123456789,
    )
    b_b = IndicatorSignalBundle(
        indicator_id="14b",
        canonical_value="http://14-cluster-b.invalid",
        gateway_merchant_ids=["MERCH_TRACE_LAB_88421"],
        vpas=["apexcollect99@ybl"],
        favicon_mmh3=123456789,
    )
    b_c = IndicatorSignalBundle(
        indicator_id="14c",
        canonical_value="http://14-cluster-c.invalid",
        gateway_merchant_ids=["MERCH_TRACE_LAB_88421"],
        vpas=["apexcollect99@ybl"],
        favicon_mmh3=123456789,
    )
    rep = extract_infrastructure_edges([b_a, b_b, b_c, cf_b])
    assert any(
        e.edge_type == EdgeType.SHARED_GATEWAY_MERCHANT_ID and e.strength == EdgeStrength.EXACT
        for e in rep.edges
    )

    clust = compute_incremental_clusters([b_a, b_b, b_c, cf_b], list(rep.edges))
    cid_a = clust.indicator_cluster_map["14a"]
    assert clust.indicator_cluster_map["14b"] == cid_a
    assert clust.indicator_cluster_map["14c"] == cid_a
    assert clust.indicator_cluster_map["cf-2"] != cid_a

    # Cytoscape neighborhood JSON (INF-6)
    cy = build_cytoscape_neighborhood(
        center_id="14a",
        nodes_meta={
            m.indicator_id: {
                "canonical_value": m.canonical_value,
                "cluster_id": clust.indicator_cluster_map[m.indicator_id],
            }
            for m in (b_a, b_b, b_c)
        },
        edges=[
            {
                "id": f"{e.src_indicator_id}-{e.dst_indicator_id}-{e.edge_type.value}",
                "src_indicator_id": e.src_indicator_id,
                "dst_indicator_id": e.dst_indicator_id,
                "edge_type": e.edge_type.value,
                "strength": e.strength.value,
                "weight": e.weight,
                "evidence_ref": e.evidence,
            }
            for e in rep.edges
        ],
        cluster_summary={"cluster_id": cid_a, "size": 3},
        depth=2,
    )
    assert cy["stats"]["node_count"] == 3
    assert cy["cluster"]["size"] == 3
    assert len(cy["elements"]["edges"]) >= 6
