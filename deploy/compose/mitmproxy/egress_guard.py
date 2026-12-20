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

    if method not in ALLOWED_METHODS or has_body:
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
    headers = {k.lower(): v for k, v in flow.response.headers.items()}
    disp = headers.get("content-disposition", "").lower()
    ctype = headers.get("content-type", "").lower()
    is_dl = (
        "attachment" in disp
        or "application/vnd.android.package-archive" in ctype
        or urlsplit(flow.request.pretty_url).path.lower().endswith(DOWNLOAD_EXTENSIONS)
    )
    if is_dl and flow.response.raw_content:
        _QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(flow.response.raw_content).hexdigest()
        (_QUARANTINE_DIR / f"{digest}.quarantine").write_bytes(flow.response.raw_content)
