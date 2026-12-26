"""Controlled Playwright Web Collector with dual-layer guardrails & WORM manifests (COL-1..12)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.async_api import BrowserContext, Page, Request, Route, async_playwright
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import WARCWriter

from trace_domain import FailureCode
from trace_evidence import (
    CaptureManifest,
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
)
from trace_worker_enclave.mitmproxy_guard import _is_blocked_ssrf_target
from trace_worker_enclave.quarantine import QuarantineResult, QuarantineScanner

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


async def _safe_passive_get(
    client: httpx.AsyncClient, url: str, *, max_redirects: int = 3
) -> httpx.Response | None:
    cur = url
    for _ in range(max_redirects + 1):
        if _is_blocked_ssrf_target(cur):
            return None
        resp = await client.get(cur)
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location")
            if not loc:
                return resp
            cur = urljoin(cur, loc)
            continue
        return resp
    return None


_GUARDRAIL_INIT_SCRIPT = """
(() => {
  window.__traceBlockedEvents = window.__traceBlockedEvents || [];
  const logBlock = (kind, target, method) => {
    window.__traceBlockedEvents.push({
      event: "GUARDRAIL_BLOCKED",
      layer: "browser_dom",
      kind: kind,
      method: method || "POST",
      url: String(target || window.location.href),
      ts: new Date().toISOString()
    });
  };

  window.addEventListener("submit", (ev) => {
    ev.preventDefault();
    ev.stopImmediatePropagation();
    const form = ev.target;
    logBlock("form_submit_event", form && form.action, form && form.method);
  }, true);

  if (window.HTMLFormElement) {
    HTMLFormElement.prototype.submit = function () {
      logBlock("form_proto_submit", this.action, this.method);
    };
    if (HTMLFormElement.prototype.requestSubmit) {
      HTMLFormElement.prototype.requestSubmit = function () {
        logBlock("form_proto_requestSubmit", this.action, this.method);
      };
    }
  }

  if (navigator.sendBeacon) {
    navigator.sendBeacon = function (url) {
      logBlock("navigator_sendBeacon", url, "POST");
      return false;
    };
  }

  const origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      const method = ((init && init.method) || (input && input.method) || "GET").toUpperCase();
      const hasBody = Boolean(init && init.body);
      if (!["GET", "HEAD", "OPTIONS"].includes(method) || hasBody) {
        const u = typeof input === "string" ? input : (input && input.url) || "";
        logBlock("fetch_blocked", u, method);
        return Promise.reject(new Error("TRACE_BROWSER_GUARDRAIL_BLOCKED"));
      }
      return origFetch.apply(this, arguments);
    };
  }
})();
"""

_PARKED_RE = re.compile(
    r"(domain\s+(?:is\s+)?for\s+sale|buy\s+this\s+domain|parked\s+free|sedoparking)",
    re.IGNORECASE,
)
_CAPTCHA_RE = re.compile(
    r"(cf-turnstile|g-recaptcha|h-captcha|verify\s+you\s+are\s+human|i\s+am\s+not\s+a\s+robot|"
    r"F06_CAPTCHA_BOT_PROTECTION)",
    re.IGNORECASE,
)
_LOGIN_RE = re.compile(
    r"(F02_LOGIN_REQUIRED|member\s+authentication\s+required|sign\s+in\s+to\s+.*continue|"
    r"log\s+in\s+to\s+continue)",
    re.IGNORECASE,
)
_PRIVATE_PROFILE_RE = re.compile(
    r"(this\s+(?:account|profile|page)\s+is\s+private|private\s+profile|content\s+isn'?t\s+available)",
    re.IGNORECASE,
)
_SUSPENDED_RE = re.compile(
    r"(account\s+suspended|profile\s+(?:suspended|disabled|terminated)|page\s+has\s+been\s+suspended|"
    r"channel\s+(?:has\s+been\s+)?terminated)",
    re.IGNORECASE,
)
_EXPIRED_DOMAIN_RE = re.compile(
    r"(this\s+domain\s+(?:has\s+)?expired|domain\s+name\s+has\s+expired|renewal\s+grace\s+period)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class EgressProfileSpec:
    name: str
    user_agent: str
    locale: str
    accept_language: str
    viewport_width: int
    viewport_height: int
    is_mobile: bool


EGRESS_PROFILES: dict[str, EgressProfileSpec] = {
    "in-mobile": EgressProfileSpec(
        name="in-mobile",
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
        ),
        locale="en-IN",
        accept_language="en-IN,ta-IN;q=0.9,en;q=0.8",
        viewport_width=412,
        viewport_height=915,
        is_mobile=True,
    ),
    "desktop": EgressProfileSpec(
        name="desktop",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        locale="en-US",
        accept_language="en-US,en;q=0.9",
        viewport_width=1366,
        viewport_height=768,
        is_mobile=False,
    ),
}


@dataclass(frozen=True)
class CollectionOutput:
    """Complete result from a controlled Enclave collection run."""

    capture_id: UUID
    job_id: UUID
    target_url: str
    final_url: str
    http_status: int | None
    failure_code: FailureCode | None
    resolved_ip: str | None
    redirect_chain: tuple[dict[str, Any], ...]
    page_flags: dict[str, Any]
    guardrail_blocks: tuple[dict[str, Any], ...]
    quarantine_findings: tuple[QuarantineResult, ...]
    manifest: CaptureManifest
    artefacts: tuple[EvidenceArtifactEntry, ...]
    dom_html: str
    visible_text: str
    failure_detail: str | None = None


def detect_page_elements(html: str, base_url: str) -> dict[str, Any]:
    """Flag forms, sensitive inputs, contact details, and download links (COL-6)."""
    lower = html.lower()
    has_form = "<form" in lower
    has_password = 'type="password"' in lower or "type='password'" in lower
    has_login = has_password or bool(_LOGIN_RE.search(html))
    has_registration = has_form and any(
        k in lower for k in ("register", "application", "full_name", "beneficiary", "sign up")
    )
    has_payment = any(
        k in lower for k in ("upi://", "checkout", "deposit", "payment", "merchant", "vpa")
    )
    has_otp = "otp" in lower
    has_aadhaar = "aadhaar" in lower or "aadhar" in lower
    has_pan = bool(re.search(r'\bname=["\']?pan\b|pan\s+number', lower))
    has_card = any(k in lower for k in ("card number", "cvv", "gift card", "claim_code", "voucher"))

    contacts = sorted(
        set(re.findall(r"(?:tel:\+?[\d-]+|https?://wa\.me/\d+|https?://t\.me/[A-Za-z0-9_]+)", html))
    )
    hrefs = re.findall(r'href=["\']([^"\']+)["\']', html, flags=re.IGNORECASE)
    downloads = sorted(
        {
            urljoin(base_url, h)
            for h in hrefs
            if any(ext in h.lower() for ext in (".apk", ".exe", "/download/", "eicar"))
        }
    )
    return {
        "has_form": has_form,
        "has_login_form": has_login,
        "has_registration_form": has_registration,
        "has_password_field": has_password,
        "has_payment_form": has_payment,
        "has_otp_field": has_otp,
        "has_aadhaar_field": has_aadhaar,
        "has_pan_field": has_pan,
        "has_card_or_voucher_field": has_card,
        "contact_handles": contacts,
        "download_links": downloads,
    }


def classify_failure_detail(
    *,
    http_status: int | None,
    html: str,
    url: str,
    error_text: str | None = None,
    quarantine_results: list[QuarantineResult] | None = None,
) -> tuple[FailureCode | None, str | None]:
    """Classify capture outcomes into FailureCode plus sub-reason detail (B(d), COL-7)."""
    if quarantine_results and any(q.status == "quarantined_malicious" for q in quarantine_results):
        return FailureCode.F14_QUARANTINE_MALWARE, "quarantined_malicious"

    if error_text:
        err = error_text.lower()
        if "ssl" in err or "cert" in err or "tls" in err:
            return FailureCode.F05_TLS_ERROR, "tls_error"
        if "expired" in err:
            return FailureCode.F03_DNS_NXDOMAIN, "domain_expired"
        if "err_name_not_resolved" in err or "nxdomain" in err:
            return FailureCode.F03_DNS_NXDOMAIN, "dns_nxdomain"
        if "timeout" in err or "timed out" in err:
            return FailureCode.F04_TIMEOUT, "timeout"
        if "too many redirects" in err or "redirect" in err:
            return FailureCode.F11_REDIRECT_LOOP, "redirect_loop"
        if "guardrail" in err:
            return FailureCode.F13_EGRESS_GUARD_BLOCKED, "egress_guard_blocked"
        return FailureCode.F01_UNAVAILABLE, "unavailable"

    if _CAPTCHA_RE.search(html):
        return FailureCode.F06_CAPTCHA_BOT_PROTECTION, "captcha_bot_protection"
    if _SUSPENDED_RE.search(html):
        return FailureCode.F08_HTTP_4XX_FORBIDDEN, "account_suspended"
    if _PRIVATE_PROFILE_RE.search(html):
        return FailureCode.F02_LOGIN_REQUIRED, "private_profile"
    if _LOGIN_RE.search(html):
        return FailureCode.F02_LOGIN_REQUIRED, "login_required"
    if _EXPIRED_DOMAIN_RE.search(html):
        return FailureCode.F03_DNS_NXDOMAIN, "domain_expired"
    if http_status in (401,):
        return FailureCode.F02_LOGIN_REQUIRED, "login_required"
    if http_status in (404, 410):
        return FailureCode.F01_UNAVAILABLE, "page_unavailable"
    if http_status == 403:
        return FailureCode.F08_HTTP_4XX_FORBIDDEN, "access_denied"
    if http_status == 451:
        return FailureCode.F07_GEO_BLOCKED, "geo_blocked"
    if http_status is not None and 400 <= http_status < 500:
        return FailureCode.F08_HTTP_4XX_FORBIDDEN, f"http_{http_status}"
    if http_status is not None and http_status >= 500:
        return FailureCode.F09_HTTP_5XX_SERVER_ERROR, f"http_{http_status}"
    if _PARKED_RE.search(html):
        return FailureCode.F15_PARKED_DOMAIN, "parked_domain"
    if not html.strip():
        return FailureCode.F10_EMPTY_OR_CORRUPT_RESPONSE, "empty_or_corrupt"
    return None, None


def classify_failure(
    *,
    http_status: int | None,
    html: str,
    url: str,
    error_text: str | None = None,
    quarantine_results: list[QuarantineResult] | None = None,
) -> FailureCode | None:
    """Classify capture outcomes cleanly into the 16-code FailureCode taxonomy (COL-7)."""
    code, _detail = classify_failure_detail(
        http_status=http_status,
        html=html,
        url=url,
        error_text=error_text,
        quarantine_results=quarantine_results,
    )
    return code


def _build_warc_bytes(url: str, status: int, headers: dict[str, str], html: str) -> bytes:
    buf = io.BytesIO()
    writer = WARCWriter(buf, gzip=True)
    payload = html.encode("utf-8", errors="replace")
    http_headers = StatusAndHeaders(
        f"{status} OK",
        [(k, v) for k, v in headers.items()],
        protocol="HTTP/1.1",
    )
    record = writer.create_warc_record(
        url,
        "response",
        payload=io.BytesIO(payload),
        http_headers=http_headers,
    )
    writer.write_record(record)
    return buf.getvalue()


async def _setup_context_guardrails(
    context: BrowserContext, guardrail_blocks: list[dict[str, Any]]
) -> None:
    await context.add_init_script(_GUARDRAIL_INIT_SCRIPT)

    async def _route_handler(route: Route, request: Request) -> None:
        method = request.method.upper()
        has_body = bool(request.post_data_buffer)
        if method not in ALLOWED_METHODS or has_body:
            guardrail_blocks.append(
                {
                    "event": "GUARDRAIL_BLOCKED",
                    "layer": "playwright_route",
                    "method": method,
                    "url": request.url,
                    "resource_type": request.resource_type,
                    "ts": datetime.now(UTC).isoformat(),
                }
            )
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    await context.route("**/*", _route_handler)


async def collect_url(
    url: str,
    *,
    job_id: UUID | None = None,
    egress_profile: str = "in-mobile",
    proxy_url: str | None = None,
    worm_store: WORMStore | None = None,
    quarantine_scanner: QuarantineScanner | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    capture_desktop_and_mobile: bool = True,
    timeout_ms: int = 15000,
) -> CollectionOutput:
    """Launch disposable Playwright Chromium via mitmproxy-guard and capture forensic bundle."""
    jid = job_id or uuid4()
    cid = uuid4()
    store = worm_store or WORMStore()
    scanner = quarantine_scanner or QuarantineScanner()
    priv_key = signing_key or Ed25519PrivateKey.generate()
    effective_proxy = proxy_url if proxy_url is not None else os.environ.get("TRACE_MITMPROXY_URL")

    if effective_proxy != "http://mitmproxy-guard:8888":
        raise ValueError("Collection requires the TRACE egress guard")
    primary_spec = EGRESS_PROFILES.get(egress_profile, EGRESS_PROFILES["in-mobile"])
    guardrail_blocks: list[dict[str, Any]] = []
    redirect_chain: list[dict[str, Any]] = []
    quarantine_results: list[QuarantineResult] = []
    artefacts: list[EvidenceArtifactEntry] = []

    def _store_artefact(art_type: str, filename: str, data: bytes) -> None:
        ext = filename.rsplit(".", 1)[-1] if "." in filename else "bin"
        stored = store.write_bytes(data, namespace="evidence", ext=ext)
        artefacts.append(
            EvidenceArtifactEntry(
                artifact_type=art_type,
                filename=filename,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_key=stored.storage_key,
            )
        )

    final_url = url
    http_status: int | None = None
    dom_html = ""
    visible_text = ""
    title = ""
    meta_tags: list[dict[str, str]] = []
    resp_headers: dict[str, str] = {}
    nav_error: str | None = None
    resolved_ip = None
    intercepted: dict[str, str] = {}

    with tempfile.TemporaryDirectory() as tmpdir:
        har_path = Path(tmpdir) / "network.har"
        launch_kwargs: dict[str, Any] = {"headless": True}
        if effective_proxy:
            launch_kwargs["proxy"] = {"server": effective_proxy}

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs)
            try:
                # 1. Primary capture (e.g. in-mobile)
                ctx_args: dict[str, Any] = {
                    "user_agent": primary_spec.user_agent,
                    "locale": primary_spec.locale,
                    "viewport": {
                        "width": primary_spec.viewport_width,
                        "height": primary_spec.viewport_height,
                    },
                    "is_mobile": primary_spec.is_mobile,
                    "has_touch": primary_spec.is_mobile,
                    "extra_http_headers": {"Accept-Language": primary_spec.accept_language},
                    "record_har_path": str(har_path),
                    "accept_downloads": False,
                    "service_workers": "block",
                }
                context = await browser.new_context(**ctx_args)
                await _setup_context_guardrails(context, guardrail_blocks)
                page: Page = await context.new_page()

                def _on_response(resp: Any) -> None:
                    digest = resp.headers.get("x-trace-quarantine")
                    if digest:
                        name = urlsplit(resp.url).path.rsplit("/", 1)[-1] or "download.bin"
                        intercepted.setdefault(digest, name)
                    if resp.request.is_navigation_request():
                        redirect_chain.append(
                            {
                                "url": resp.url,
                                "status": resp.status,
                                "resolved_ip": resp.headers.get("x-trace-ip"),
                                "ts": datetime.now(UTC).isoformat(),
                            }
                        )

                page.on("response", _on_response)

                t0 = time.perf_counter()
                try:
                    main_resp = await page.goto(
                        url, wait_until="domcontentloaded", timeout=timeout_ms
                    )
                    await page.wait_for_timeout(350)
                    if main_resp is not None:
                        http_status = main_resp.status
                        resp_headers = {k: str(v) for k, v in main_resp.headers.items()}
                    final_url = page.url
                    dom_html = await page.content()
                    visible_text = await page.inner_text("body")
                    title = await page.title()
                    meta_tags = await page.evaluate(
                        """() => Array.from(document.querySelectorAll('meta')).map(m => ({
                            name: m.getAttribute('name') || m.getAttribute('property') || '',
                            content: m.getAttribute('content') || ''
                        }))"""
                    )
                    dom_blocks = await page.evaluate("() => window.__traceBlockedEvents || []")
                    if isinstance(dom_blocks, list):
                        guardrail_blocks.extend(dom_blocks)

                    png_full = await page.screenshot(full_page=True)
                    png_vp = await page.screenshot(full_page=False)
                    _store_artefact(
                        f"screenshot_{primary_spec.name}_full",
                        f"{primary_spec.name}_full.png",
                        png_full,
                    )
                    _store_artefact(
                        f"screenshot_{primary_spec.name}_viewport",
                        f"{primary_spec.name}_viewport.png",
                        png_vp,
                    )
                except Exception as exc:
                    nav_error = str(exc)
                finally:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if redirect_chain:
                        redirect_chain[-1]["elapsed_ms"] = elapsed_ms
                    await context.close()

                # 2. Secondary profile capture (desktop + mobile parity per COL-3)
                if capture_desktop_and_mobile and nav_error is None:
                    alt_name = "desktop" if primary_spec.name != "desktop" else "in-mobile"
                    alt_spec = EGRESS_PROFILES[alt_name]
                    alt_ctx = await browser.new_context(
                        user_agent=alt_spec.user_agent,
                        locale=alt_spec.locale,
                        viewport={
                            "width": alt_spec.viewport_width,
                            "height": alt_spec.viewport_height,
                        },
                        is_mobile=alt_spec.is_mobile,
                        extra_http_headers={"Accept-Language": alt_spec.accept_language},
                    )
                    await _setup_context_guardrails(alt_ctx, guardrail_blocks)
                    alt_page = await alt_ctx.new_page()
                    try:
                        with contextlib.suppress(Exception):
                            await alt_page.goto(
                                url, wait_until="domcontentloaded", timeout=timeout_ms
                            )
                            await alt_page.wait_for_timeout(200)
                            alt_png = await alt_page.screenshot(full_page=True)
                            _store_artefact(
                                f"screenshot_{alt_spec.name}_full",
                                f"{alt_spec.name}_full.png",
                                alt_png,
                            )
                    finally:
                        await alt_ctx.close()
            finally:
                await browser.close()

        if har_path.exists():
            _store_artefact("har", "network.har", har_path.read_bytes())

    page_flags = detect_page_elements(dom_html, final_url)
    page_flags["title"] = title
    page_flags["meta_tags"] = meta_tags

    # Quarantine & scan download links via passive GET through proxy (COL-8)
    client_kwargs: dict[str, Any] = {"timeout": 10.0, "follow_redirects": False}
    if effective_proxy:
        client_kwargs["proxy"] = effective_proxy
    async with httpx.AsyncClient(**client_kwargs) as client:
        for dl_url in page_flags.get("download_links", []):
            try:
                r = await _safe_passive_get(client, dl_url)
                if r is None:
                    continue
                fname = urlsplit(dl_url).path.rsplit("/", 1)[-1] or "download.bin"
                if digest := r.headers.get("x-trace-quarantine"):
                    intercepted.setdefault(digest, fname)
                elif r.status_code == 403 and r.content == b"TRACE download quarantined":
                    raise RuntimeError("Proxy could not persist quarantined download")
                elif r.status_code == 200 and r.content:
                    qres = scanner.scan_and_quarantine(r.content, filename=fname)
                    quarantine_results.append(qres)
            except httpx.HTTPError:
                continue

        # Passive favicon capture (COL-4)
        fav_url = urljoin(final_url, "/favicon.ico")
        fav_match = re.search(
            r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)["\']',
            dom_html,
            flags=re.IGNORECASE,
        )
        if fav_match:
            fav_url = urljoin(final_url, fav_match.group(1))
        try:
            fr = await _safe_passive_get(client, fav_url)
            if fr is not None and fr.status_code == 200 and fr.content:
                _store_artefact("favicon", "favicon.ico", fr.content)
                page_flags["favicon_sha256"] = hashlib.sha256(fr.content).hexdigest()
        except httpx.HTTPError:
            pass

    if dom_html:
        _store_artefact("dom_html", "dom.html", dom_html.encode("utf-8"))
        _store_artefact("visible_text", "visible.txt", visible_text.encode("utf-8"))
        warc_bytes = _build_warc_bytes(final_url, http_status or 200, resp_headers, dom_html)
        _store_artefact("warc", "capture.warc.gz", warc_bytes)

    resolved_ip = resp_headers.get("x-trace-ip")
    if cert := resp_headers.get("x-trace-cert-sha256"):
        page_flags["tls_cert"] = {"sha256": cert}
    proxy_spool = Path(os.environ.get("TRACE_QUARANTINE_DIR", str(scanner.quarantine_dir)))
    for digest, filename in intercepted.items():
        if not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("Invalid proxy quarantine reference")
        blob = (proxy_spool / f"{digest}.quarantine").read_bytes()
        if hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError("Quarantine integrity failure")
        quarantine_results.append(scanner.scan_and_quarantine(blob, filename=filename))
    if any(not result.clamav_scanned for result in quarantine_results):
        raise RuntimeError("Download quarantined: ClamAV scan incomplete")

    failure_code, failure_detail = classify_failure_detail(
        http_status=http_status,
        html=dom_html,
        url=final_url,
        error_text=nav_error,
        quarantine_results=quarantine_results,
    )
    if failure_detail:
        page_flags["failure_detail"] = failure_detail

    manifest = build_and_sign_manifest(
        capture_id=cid,
        job_id=jid,
        target_url=url,
        final_url=final_url,
        artefacts=artefacts,
        private_key=priv_key,
    )
    manifest_bytes = manifest.model_dump_json(indent=2).encode("utf-8")
    _store_artefact("manifest", "manifest.json", manifest_bytes)

    return CollectionOutput(
        capture_id=cid,
        job_id=jid,
        target_url=url,
        final_url=final_url,
        http_status=http_status,
        failure_code=failure_code,
        resolved_ip=resolved_ip,
        redirect_chain=tuple(redirect_chain),
        page_flags=page_flags,
        guardrail_blocks=tuple(guardrail_blocks),
        quarantine_findings=tuple(quarantine_results),
        manifest=manifest,
        artefacts=tuple(artefacts),
        dom_html=dom_html,
        visible_text=visible_text,
        failure_detail=failure_detail,
    )
