"""Incremental clustering & Cytoscape neighborhood JSON builder (INF-3, INF-6)."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import networkx as nx
from networkx.algorithms.community import label_propagation_communities, louvain_communities

from trace_graph.models import (
    ClusterSummary,
    EdgeStrength,
    GraphEdgeCandidate,
    IndicatorSignalBundle,
)


@dataclass(frozen=True)
class ClusteringResult:
    clusters: tuple[ClusterSummary, ...]
    indicator_cluster_map: dict[str, str]


def _deterministic_cluster_id(member_ids: list[str], existing: dict[str, str] | None) -> str:
    if existing:
        existing_hits = Counter(existing[mid] for mid in member_ids if mid in existing)
        if existing_hits:
            return existing_hits.most_common(1)[0][0]
    seed = "|".join(sorted(member_ids))
    return str(uuid5(NAMESPACE_URL, f"trace-cluster:{seed}"))


def compute_incremental_clusters(
    bundles: list[IndicatorSignalBundle],
    edges: list[GraphEdgeCandidate],
    *,
    existing_cluster_map: dict[str, str] | None = None,
    weak_merge_threshold: float = 0.72,
) -> ClusteringResult:
    """Cluster indicators via exact-edge connected components + weak-edge communities (INF-3)."""
    bundle_by_id = {b.indicator_id: b for b in bundles}
    if not bundle_by_id:
        return ClusteringResult(clusters=(), indicator_cluster_map={})

    # Stage 1: Connected components over EXACT (strong) edges
    g_strong: nx.Graph = nx.Graph()
    for iid in bundle_by_id:
        g_strong.add_node(iid)
    for e in edges:
        if e.strength == EdgeStrength.EXACT:
            g_strong.add_edge(e.src_indicator_id, e.dst_indicator_id, weight=e.weight)

    strong_comps = [sorted(c) for c in nx.connected_components(g_strong)]
    node_to_comp: dict[str, int] = {}
    for idx, comp in enumerate(strong_comps):
        for nid in comp:
            node_to_comp[nid] = idx

    # Stage 2: Community detection over WEAK/SIMILARITY edges bridging strong components
    g_comp: nx.Graph = nx.Graph()
    for idx in range(len(strong_comps)):
        g_comp.add_node(idx)

    for e in edges:
        if e.strength != EdgeStrength.EXACT and e.weight >= weak_merge_threshold:
            ca = node_to_comp.get(e.src_indicator_id)
            cb = node_to_comp.get(e.dst_indicator_id)
            if ca is not None and cb is not None and ca != cb:
                prev_w = g_comp[ca][cb]["weight"] if g_comp.has_edge(ca, cb) else 0.0
                g_comp.add_edge(ca, cb, weight=prev_w + e.weight)

    if g_comp.number_of_edges() > 0:
        try:
            communities = list(louvain_communities(g_comp, weight="weight", seed=42))
        except Exception:
            communities = [set(c) for c in label_propagation_communities(g_comp)]
    else:
        communities = [{idx} for idx in range(len(strong_comps))]

    clusters_out: list[ClusterSummary] = []
    indicator_cluster_map: dict[str, str] = {}

    for comm in communities:
        members = sorted({nid for comp_idx in comm for nid in strong_comps[comp_idx]})
        member_set = set(members)
        cid = _deterministic_cluster_id(members, existing_cluster_map)
        for nid in members:
            indicator_cluster_map[nid] = cid

        strong_cnt = 0
        weak_cnt = 0
        sig_counts: Counter[str] = Counter()
        for e in edges:
            if e.src_indicator_id in member_set and e.dst_indicator_id in member_set:
                sig_counts[e.edge_type.value] += 1
                if e.strength == EdgeStrength.EXACT:
                    strong_cnt += 1
                else:
                    weak_cnt += 1

        cats = Counter(bundle_by_id[m].primary_category for m in members)
        primary_cat = cats.most_common(1)[0][0]
        dominant = tuple(k for k, _ in sig_counts.most_common(4))
        first_label = bundle_by_id[members[0]].canonical_value
        label = (
            f"Cluster: {first_label} (+{len(members) - 1} linked)"
            if len(members) > 1
            else f"Singleton: {first_label}"
        )
        conf = (
            round(min(0.99, 0.6 + 0.08 * strong_cnt + 0.04 * weak_cnt), 2)
            if (strong_cnt + weak_cnt) > 0
            else 0.5
        )
        clusters_out.append(
            ClusterSummary(
                cluster_id=cid,
                label=label[:256],
                primary_category=primary_cat,
                member_ids=tuple(members),
                size=len(members),
                strong_edge_count=strong_cnt,
                weak_edge_count=weak_cnt,
                dominant_signals=dominant,
                confidence=conf,
                summary=(
                    f"{len(members)} indicators linked by {strong_cnt} exact and "
                    f"{weak_cnt} weak/similarity edges ({', '.join(dominant) or 'standalone'})."
                ),
            )
        )

    clusters_out.sort(key=lambda c: (-c.size, c.cluster_id))
    return ClusteringResult(
        clusters=tuple(clusters_out), indicator_cluster_map=indicator_cluster_map
    )


def build_cytoscape_neighborhood(
    *,
    center_id: str,
    nodes_meta: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    cluster_summary: dict[str, Any] | None = None,
    depth: int = 2,
) -> dict[str, Any]:
    """Build Cytoscape.js compatible `{elements: {nodes, edges}, cluster}` JSON (INF-6)."""
    adj: dict[str, list[dict[str, Any]]] = {}
    for e in edges:
        src = str(e["src_indicator_id"])
        dst = str(e["dst_indicator_id"])
        adj.setdefault(src, []).append(e)
        adj.setdefault(dst, []).append(e)

    visited_nodes: set[str] = {center_id}
    visited_edge_ids: set[str] = set()
    kept_edges: list[dict[str, Any]] = []
    q: deque[tuple[str, int]] = deque([(center_id, 0)])

    while q:
        cur, dist = q.popleft()
        if dist >= depth:
            continue
        for e in adj.get(cur, []):
            default_eid = f"{e['src_indicator_id']}->{e['dst_indicator_id']}:{e['edge_type']}"
            eid = str(e.get("id") or default_eid)
            if eid not in visited_edge_ids:
                visited_edge_ids.add(eid)
                kept_edges.append(e)
            src_id = str(e["src_indicator_id"])
            nxt = str(e["dst_indicator_id"]) if src_id == cur else src_id
            if nxt not in visited_nodes:
                visited_nodes.add(nxt)
                q.append((nxt, dist + 1))

    cy_nodes = []
    for nid in sorted(visited_nodes):
        meta = nodes_meta.get(nid, {})
        cy_nodes.append(
            {
                "data": {
                    "id": nid,
                    "label": meta.get("canonical_value", nid),
                    "indicator_type": meta.get("indicator_type", "url"),
                    "registry_status": meta.get("registry_status", "new"),
                    "cluster_id": meta.get("cluster_id"),
                    "is_center": nid == center_id,
                }
            }
        )

    cy_edges = [
        {
            "data": {
                "id": str(
                    e.get("id")
                    or f"{e['src_indicator_id']}-{e['dst_indicator_id']}-{e['edge_type']}"
                ),
                "source": str(e["src_indicator_id"]),
                "target": str(e["dst_indicator_id"]),
                "edge_type": str(e["edge_type"]),
                "strength": str(e.get("strength", "exact")),
                "weight": float(e.get("weight", 1.0)),
                "evidence_ref": e.get("evidence_ref", {}),
            }
        }
        for e in kept_edges
    ]

    return {
        "center_indicator_id": center_id,
        "depth": depth,
        "cluster": cluster_summary,
        "elements": {
            "nodes": cy_nodes,
            "edges": cy_edges,
        },
        "stats": {
            "node_count": len(cy_nodes),
            "edge_count": len(cy_edges),
        },
    }
