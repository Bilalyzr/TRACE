"""Payment gateway fingerprinting from HAR, JS SDK URLs, iframes, and scripts (PAY-5)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

_GATEWAY_HOST_SIGNATURES: dict[str, tuple[str, ...]] = {
    "razorpay": ("checkout.razorpay.com", "api.razorpay.com", "rzp.io", "razorpay.me"),
    "cashfree": ("sdk.cashfree.com", "payments.cashfree.com", "cashfree.com"),
    "payu": ("secure.payu.in", "payu.in", "payubiz.in"),
    "ccavenue": ("secure.ccavenue.com", "ccavenue.com"),
    "billdesk": ("pgi.billdesk.com", "billdesk.com"),
    "phonepe_pg": ("mercury.phonepe.com", "api.phonepe.com", "phon.pe"),
    "paytm_pg": ("securegw.paytm.in", "paytm.me"),
    "instamojo": ("js.instamojo.com", "instamojo.com"),
    "stripe": ("js.stripe.com", "checkout.stripe.com"),
    "paypal": ("paypal.com", "paypalobjects.com"),
    "easebuzz": ("pay.easebuzz.in", "easebuzz.in"),
    "juspay": ("api.juspay.in", "juspay.in"),
    "cryptomus": ("pay.cryptomus.com", "cryptomus.com"),
    "nowpayments": ("nowpayments.io",),
}

_SRC_URL_RE = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_MERCHANT_ID_RES = (
    re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{10,24}\b"),
    re.compile(
        r"""(?:merchantId|merchant_id|key_id|mid)\s*[:=]\s*["']([A-Za-z0-9_-]{4,64})["']""",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class GatewayFingerprintResult:
    """Detected payment gateways, checkout hosts, and exposed merchant IDs."""

    gateways: tuple[str, ...]
    checkout_urls: tuple[str, ...]
    checkout_domains: tuple[str, ...]
    merchant_ids: tuple[str, ...]
    unidentified_gateway_activity: bool


def fingerprint_gateways(
    *,
    html: str = "",
    har_entries: list[dict[str, Any]] | None = None,
    js_texts: list[str] | None = None,
    site_domain: str = "",
) -> GatewayFingerprintResult:
    """Inspect HAR requests, script/iframe URLs, and inline checkout snippets (PAY-5)."""
    urls: list[str] = []
    if html:
        urls.extend(_SRC_URL_RE.findall(html))
    for entry in har_entries or []:
        req = entry.get("request") if isinstance(entry, dict) else None
        if isinstance(req, dict) and req.get("url"):
            urls.append(str(req["url"]))

    found_gateways: list[str] = []
    checkout_urls: list[str] = []
    checkout_domains: list[str] = []

    for raw_url in urls:
        lower = raw_url.lower()
        host = (urlsplit(raw_url).hostname or "").lower()
        matched_gw: str | None = None
        for gw, patterns in _GATEWAY_HOST_SIGNATURES.items():
            if any(p in host or p in lower for p in patterns):
                matched_gw = gw
                if gw not in found_gateways:
                    found_gateways.append(gw)
                break
        if matched_gw or any(
            k in lower for k in ("checkout", "payment", "gateway", "pay-sdk", "shared-checkout")
        ):
            if raw_url not in checkout_urls:
                checkout_urls.append(raw_url)
            if host and host != site_domain.lower() and host not in checkout_domains:
                checkout_domains.append(host)

    corpus = "\n".join([html, *(js_texts or [])])
    merchant_ids: list[str] = []
    for pat in _MERCHANT_ID_RES:
        for hit in pat.findall(corpus):
            val = str(hit).strip()
            if val and val not in merchant_ids:
                merchant_ids.append(val)

    unidentified = bool((checkout_urls or merchant_ids) and not found_gateways)

    return GatewayFingerprintResult(
        gateways=tuple(found_gateways),
        checkout_urls=tuple(checkout_urls),
        checkout_domains=tuple(checkout_domains),
        merchant_ids=tuple(merchant_ids),
        unidentified_gateway_activity=unidentified,
    )
