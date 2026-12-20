"""TRACE Collection Enclave proxy-layer egress guard (mitmproxy addon).

Enforces Dual-Layer Egress Block:
- Blocks all POST, PUT, PATCH, DELETE requests and any request carrying a body.
- Permits only passive read-only GET/HEAD/OPTIONS requests.
"""

from mitmproxy import http

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def request(flow: http.HTTPFlow) -> None:
    method = flow.request.method.upper()
    has_body = bool(flow.request.raw_content and len(flow.request.raw_content) > 0)

    if method not in ALLOWED_METHODS or has_body:
        flow.response = http.Response.make(
            403,
            b"TRACE_EGRESS_GUARD_BLOCKED: outbound body or mutating HTTP method forbidden",
            {"Content-Type": "text/plain; charset=utf-8"},
        )
