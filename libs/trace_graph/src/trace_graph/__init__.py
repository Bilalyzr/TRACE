"""TRACE infrastructure correlation, CDN noise control, and incremental clustering."""

from trace_graph.clustering import (
    ClusteringResult,
    build_cytoscape_neighborhood,
    compute_incremental_clusters,
)
from trace_graph.edges import (
    EdgeExtractionReport,
    extract_infrastructure_edges,
    is_cdn_or_shared_ip,
)
from trace_graph.models import (
    EXACT_EDGE_TYPES,
    ClusterSummary,
    EdgeStrength,
    EdgeType,
    GraphEdgeCandidate,
    IndicatorSignalBundle,
)

__version__ = "0.1.0"

__all__ = [
    "EXACT_EDGE_TYPES",
    "ClusterSummary",
    "ClusteringResult",
    "EdgeExtractionReport",
    "EdgeStrength",
    "EdgeType",
    "GraphEdgeCandidate",
    "IndicatorSignalBundle",
    "__version__",
    "build_cytoscape_neighborhood",
    "compute_incremental_clusters",
    "extract_infrastructure_edges",
    "is_cdn_or_shared_ip",
]
