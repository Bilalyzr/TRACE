"""TRACE Collection Enclave proxy-layer egress guard (mitmproxy addon).

Enforces Dual-Layer Egress Block + rate limits + HAR logging + download quarantine.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import http

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DOWNLOAD_EXTENSIONS = (".apk", ".exe", ".msi", ".bat", ".scr", ".zip", ".rar")
_INTERNAL_SSRF_HOSTS = frozenset(
    {
        "nats",
        "clamav",
        "mitmproxy-guard",
        "postgres",
        "opa",
        "keycloak",
        "openbao",
        "valkey",
        "temporal",
        "temporal-ui",
        "api",
        "worker-core",
        "worker-enclave",
        "traefik",
        "langfuse",
        "prometheus",
        "grafana",
        "loki",
        "metadata.google.internal",
    }
)
_INTERNAL_SSRF_PORTS = frozenset({4222, 8222, 5432, 6379, 8181, 8200, 7233, 3310})


def _is_blocked_ssrf(url: str) -> bool:
    import ipaddress
    import socket

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host == "localhost" or host in _INTERNAL_SSRF_HOSTS:
        return True
    if host.startswith("169.254.") or host in {"::", "::1"}:
        return True
    if parsed.port in _INTERNAL_SSRF_PORTS:
        return True

    allow_lab = os.environ.get("TRACE_SYNTHETIC_RANGE") == "1" and host in {
        "scam-range",
        "scam-range.test",
    }

    def _ip_blocked(raw: str) -> bool:
        ip_obj = ipaddress.ip_address(raw)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_loopback:
            return True
        return bool(
            not allow_lab
            and (
                ip_obj.is_private
                or (
                    isinstance(ip_obj, ipaddress.IPv4Address)
                    and ip_obj in ipaddress.ip_network("100.64.0.0/10")
                )
            )
        )

    try:
        return _ip_blocked(host)
    except ValueError:
        pass
    try:
        for _fam, _type, _proto, _canon, sockaddr in socket.getaddrinfo(
            host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        ):
            ip_str = str(sockaddr[0])
            if _ip_blocked(ip_str):
                return True
    except OSError:
        return False
    return False


_DOMAIN_HITS: dict[str, deque[float]] = defaultdict(deque)
_TOTAL_REQUESTS = 0
_MAX_PER_MIN = int(os.environ.get("TRACE_PROXY_MAX_PER_DOMAIN_MIN", "120"))
_MAX_BUDGET = int(os.environ.get("TRACE_PROXY_CRAWL_BUDGET", "500"))
_TMP_DIR = Path(tempfile.gettempdir())
_LOG_PATH = Path(os.environ.get("TRACE_GUARDRAIL_LOG", str(_TMP_DIR / "trace_guardrail.jsonl")))
_QUARANTINE_DIR = Path(os.environ.get("TRACE_QUARANTINE_DIR", str(_TMP_DIR / "trace_quarantine")))


def _log_block(event: str, method: str, url: str, reason: str) -> None:
    try:
        _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "event": event,
                        "method": method,
                        "url": url,
                        "reason": reason,
                        "ts": datetime.now(UTC).isoformat(),
                    }
                )
                + "\n"
            )
    except OSError:
        pass


def request(flow: http.HTTPFlow) -> None:
    global _TOTAL_REQUESTS
    method = flow.request.method.upper()
    has_body = bool(flow.request.raw_content and len(flow.request.raw_content) > 0)

    is_form = (
        flow.request.headers.get("content-type", "")
        .lower()
        .startswith(("application/x-www-form-urlencoded", "multipart/form-data"))
    )
    is_navigation = flow.request.headers.get("sec-fetch-mode") == "navigate"
    if (
        method not in ALLOWED_METHODS
        or has_body
        or is_form
        or (is_navigation and "?" in flow.request.pretty_url)
        or _is_blocked_ssrf(flow.request.pretty_url)
    ):
        reason = "TRACE_EGRESS_GUARD_BLOCKED: outbound body or mutating HTTP method forbidden"
        _log_block("GUARDRAIL_BLOCKED", method, flow.request.pretty_url, reason)
        flow.response = http.Response.make(
            403,
            reason.encode("utf-8"),
            {"Content-Type": "text/plain; charset=utf-8"},
        )
        return

    _TOTAL_REQUESTS += 1
    if _TOTAL_REQUESTS > _MAX_BUDGET:
        _log_block("BUDGET_BLOCKED", method, flow.request.pretty_url, "Crawl budget exceeded")
        flow.response = http.Response.make(
            429, b"Crawl budget exceeded", {"Content-Type": "text/plain"}
        )
        return

    host = (urlsplit(flow.request.pretty_url).hostname or "unknown").lower()
    now = time.monotonic()
    dq = _DOMAIN_HITS[host]
    while dq and (now - dq[0]) > 60.0:
        dq.popleft()
    if len(dq) >= _MAX_PER_MIN:
        _log_block("RATE_LIMIT_BLOCKED", method, flow.request.pretty_url, f"Rate limit: {host}")
        flow.response = http.Response.make(
            429, b"Rate limit exceeded", {"Content-Type": "text/plain"}
        )
        return
    dq.append(now)


def response(flow: http.HTTPFlow) -> None:
    if flow.response is None:
        return
    for key in ("x-trace-quarantine", "x-trace-ip", "x-trace-cert-sha256"):
        flow.response.headers.pop(key, None)
    if flow.server_conn.peername:
        flow.response.headers["x-trace-ip"] = flow.server_conn.peername[0]
    if flow.server_conn.certificate_list:
        cert = flow.server_conn.certificate_list[0]
        flow.response.headers["x-trace-cert-sha256"] = hashlib.sha256(cert.to_pem()).hexdigest()
    headers = {k.lower(): v for k, v in flow.response.headers.items()}
    disp = headers.get("content-disposition", "").lower()
    ctype = headers.get("content-type", "").lower()
    is_dl = (
        "attachment" in disp
        or "application/octet-stream" in ctype
        or "application/vnd.android.package-archive" in ctype
        or urlsplit(flow.request.pretty_url).path.lower().endswith(DOWNLOAD_EXTENSIONS)
    )
    if is_dl and flow.response.raw_content:
        data = flow.response.content or flow.response.raw_content
        digest = hashlib.sha256(data).hexdigest()
        try:
            _QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
            (_QUARANTINE_DIR / f"{digest}.quarantine").write_bytes(data)
        except OSError as exc:
            _log_block(
                "QUARANTINE_WRITE_ERROR", flow.request.method, flow.request.pretty_url, str(exc)
            )
        flow.response = http.Response.make(403, b"TRACE download quarantined")
        flow.response.headers["x-trace-quarantine"] = digest
