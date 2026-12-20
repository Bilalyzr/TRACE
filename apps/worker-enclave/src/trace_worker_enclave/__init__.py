"""TRACE Collection Enclave worker package."""

from trace_worker_enclave.collector import (
    CollectionOutput,
    classify_failure,
    collect_url,
    detect_page_elements,
)
from trace_worker_enclave.enricher import (
    DomainEnricher,
    EnrichmentBundle,
    detect_cdn_waf,
    lookup_ip_asn_geo,
)
from trace_worker_enclave.mitmproxy_guard import GuardrailPolicyEngine
from trace_worker_enclave.nats_bridge import (
    decode_collect_request,
    decode_enrich_request,
    publish_collect_result,
    publish_enrich_result,
)
from trace_worker_enclave.nav_agent import BoundedNavigationAgent, NavActionDecision, NavResult
from trace_worker_enclave.quarantine import QuarantineResult, QuarantineScanner
from trace_worker_enclave.worker import (
    process_collect_message,
    process_enrich_message,
    run_enclave_worker,
)

__version__ = "0.1.0"

__all__ = [
    "BoundedNavigationAgent",
    "CollectionOutput",
    "DomainEnricher",
    "EnrichmentBundle",
    "GuardrailPolicyEngine",
    "NavActionDecision",
    "NavResult",
    "QuarantineResult",
    "QuarantineScanner",
    "__version__",
    "classify_failure",
    "collect_url",
    "decode_collect_request",
    "decode_enrich_request",
    "detect_cdn_waf",
    "detect_page_elements",
    "lookup_ip_asn_geo",
    "process_collect_message",
    "process_enrich_message",
    "publish_collect_result",
    "publish_enrich_result",
    "run_enclave_worker",
]
