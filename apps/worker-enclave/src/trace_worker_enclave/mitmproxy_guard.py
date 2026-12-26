"""Hard Guardrail Proxy addon for mitmproxy (COL-8, COL-11).

Blocks all POST/PUT/PATCH/DELETE and body-bearing requests, enforces per-domain rate limits
and crawl budgets, captures HAR entries, and routes downloads to quarantine.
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
from typing import Any
from urllib.parse import urlsplit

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


def _is_blocked_ssrf_target(url: str) -> bool:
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


class GuardrailPolicyEngine:
    """Testable policy/HAR/rate-limit/quarantine core shared with mitmproxy addon."""

    def __init__(
        self,
        *,
        max_requests_per_domain_per_min: int = 60,
        max_crawl_budget: int = 120,
        log_path: str | Path | None = None,
        quarantine_dir: str | Path | None = None,
    ) -> None:
        self.max_requests_per_domain_per_min = max_requests_per_domain_per_min
        self.max_crawl_budget = max_crawl_budget
        self.log_path = Path(
            log_path
            or os.environ.get("TRACE_GUARDRAIL_LOG")
            or Path(tempfile.gettempdir()) / "trace_guardrail.jsonl"
        )
        self.quarantine_dir = Path(
            quarantine_dir
            or os.environ.get("TRACE_QUARANTINE_DIR")
            or Path(tempfile.gettempdir()) / "trace_quarantine"
        )
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self._domain_hits: dict[str, deque[float]] = defaultdict(deque)
        self._total_requests = 0
        self.blocked_events: list[dict[str, Any]] = []
        self.har_entries: list[dict[str, Any]] = []
        self.quarantined_downloads: list[dict[str, Any]] = []

    def _log_block(self, *, event_type: str, method: str, url: str, reason: str) -> None:
        rec = {
            "event": event_type,
            "method": method,
            "url": url,
            "reason": reason,
            "ts": datetime.now(UTC).isoformat(),
        }
        self.blocked_events.append(rec)
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    def evaluate_request(self, *, method: str, url: str, body: bytes | None) -> tuple[int, str]:
        """Return (0, 'ALLOW') or (http_status, reason)."""
        upper = method.upper()
        has_body = bool(body and len(body) > 0)
        if upper not in ALLOWED_METHODS or has_body:
            reason = f"TRACE_EGRESS_GUARD_BLOCKED: forbidden method={upper} has_body={has_body}"
            self._log_block(event_type="GUARDRAIL_BLOCKED", method=upper, url=url, reason=reason)
            return 403, reason
        if _is_blocked_ssrf_target(url):
            reason = "TRACE_EGRESS_GUARD_BLOCKED: internal/metadata SSRF target forbidden"
            self._log_block(event_type="GUARDRAIL_BLOCKED", method=upper, url=url, reason=reason)
            return 403, reason

        self._total_requests += 1
        if self._total_requests > self.max_crawl_budget:
            reason = f"Crawl budget exceeded ({self.max_crawl_budget})"
            self._log_block(event_type="BUDGET_BLOCKED", method=upper, url=url, reason=reason)
            return 429, reason

        host = (urlsplit(url).hostname or "unknown").lower()
        now = time.monotonic()
        dq = self._domain_hits[host]
        while dq and (now - dq[0]) > 60.0:
            dq.popleft()
        if len(dq) >= self.max_requests_per_domain_per_min:
            reason = f"Per-domain rate limit exceeded for {host}"
            self._log_block(event_type="RATE_LIMIT_BLOCKED", method=upper, url=url, reason=reason)
            return 429, reason
        dq.append(now)
        return 0, "ALLOW"

    def record_response(
        self,
        *,
        method: str,
        url: str,
        status_code: int,
        headers: dict[str, str],
        content: bytes,
        duration_ms: float = 0.0,
    ) -> str | None:
        self.har_entries.append(
            {
                "startedDateTime": datetime.now(UTC).isoformat(),
                "time": duration_ms,
                "request": {"method": method, "url": url},
                "response": {
                    "status": status_code,
                    "headers": [{"name": k, "value": v} for k, v in headers.items()],
                    "bodySize": len(content),
                },
            }
        )
        disp = headers.get("content-disposition", "").lower()
        ctype = headers.get("content-type", "").lower()
        is_download = (
            "attachment" in disp
            or "application/octet-stream" in ctype
            or "application/vnd.android.package-archive" in ctype
            or urlsplit(url).path.lower().endswith(DOWNLOAD_EXTENSIONS)
        )
        if is_download and content:
            digest = hashlib.sha256(content).hexdigest()
            q_file = self.quarantine_dir / f"{digest}.quarantine"
            q_file.write_bytes(content)
            self.quarantined_downloads.append(
                {
                    "url": url,
                    "sha256": digest,
                    "size_bytes": len(content),
                    "quarantine_path": str(q_file),
                }
            )
            return digest
        return None


_POLICY = GuardrailPolicyEngine()

try:
    from mitmproxy import http  # pragma: no cover

    def request(flow: http.HTTPFlow) -> None:  # pragma: no cover
        code, reason = _POLICY.evaluate_request(
            method=flow.request.method,
            url=flow.request.pretty_url,
            body=flow.request.raw_content,
        )
        if code != 0:
            flow.response = http.Response.make(
                code,
                reason.encode("utf-8"),
                {"Content-Type": "text/plain; charset=utf-8"},
            )

    def response(flow: http.HTTPFlow) -> None:  # pragma: no cover
        if flow.response is None:
            return
        for key in ("x-trace-quarantine", "x-trace-ip", "x-trace-cert-sha256"):
            flow.response.headers.pop(key, None)
        headers = {k.lower(): v for k, v in flow.response.headers.items()}
        content = flow.response.content or flow.response.raw_content or b""
        digest = _POLICY.record_response(
            method=flow.request.method,
            url=flow.request.pretty_url,
            status_code=flow.response.status_code,
            headers=headers,
            content=content,
        )
        if digest is not None:
            flow.response = http.Response.make(
                403,
                b"TRACE download quarantined",
                {"Content-Type": "text/plain; charset=utf-8", "x-trace-quarantine": digest},
            )

except ImportError:
    # mitmproxy package is installed inside the mitmproxy-guard container
    pass
