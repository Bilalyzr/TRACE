"""Payment Intelligence analyzer (M10: PAY-1..PAY-10, Appendix A.1 P01-P16)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from trace_domain import IndicatorType
from trace_extract import extract_indicators
from trace_worker_core.payment.gateways import GatewayFingerprintResult, fingerprint_gateways
from trace_worker_core.payment.heuristics import (
    entity_mismatch,
    looks_like_personal_name,
    vpa_inconsistent_with_entity,
)
from trace_worker_core.payment.ocr import OCRPaymentExtraction, analyze_payment_images_ocr
from trace_worker_core.payment.qr import UPIPaymentURI, extract_upi_qrs
from trace_worker_core.payment.vpa_ifsc import (
    IFSCDetail,
    VPAMapping,
    map_vpa_to_psp,
    validate_and_enrich_ifsc,
)

_GIFT_CARD_RE = re.compile(
    r"(gift\s*card|e-?voucher|voucher\s*pin|pay\s+(?:by|with|via)\s+vouchers?\b|claim\s*code|google\s*play\s*(?:card|code)|"
    r"amazon\s*pay\s*(?:gift|voucher)|itunes\s*card|steam\s*wallet)",
    re.IGNORECASE,
)
_GIFT_CARD_PROMO_ONLY_RE = re.compile(
    r"\b(?:free|bonus|win|reward|complimentary|loyalty)\s+(?:\w+\s+){0,2}gift\s*card\b",
    re.IGNORECASE,
)
_GIFT_CARD_DEMAND_RE = re.compile(
    r"(?:pay\s+(?:via|with|using)|send|buy|redeem|submit|purchase|enter)\s+"
    r"(?:\w+\s+){0,3}(?:gift\s*card|voucher|claim\s*code|pin)|"
    r"(?:voucher\s*pin|claim\s*code|gift\s*card\s+(?:only|payment|code|pin))",
    re.IGNORECASE,
)
_BANK_TRANSFER_RE = re.compile(
    r"(\b(?:imps|neft|rtgs)\b|bank\s*(?:account\s+)?transfer|account\s*number|ifsc|a/c|கணக்கு)",
    re.IGNORECASE,
)
_NETBANKING_RE = re.compile(r"(net\s*banking|internet\s*banking)", re.IGNORECASE)
_CARD_RE = re.compile(
    r"(credit\s*card|debit\s*card|cvv|expiry\s*date|card\s*number)", re.IGNORECASE
)
_WALLET_RE = re.compile(
    r"(paytm\s*wallet|mobikwik|freecharge|amazon\s*pay\s*wallet)", re.IGNORECASE
)
_INTL_RE = re.compile(r"(swift|iban|western\s*union|moneygram|wire\s*transfer)", re.IGNORECASE)
_SUSP_DOMAIN_RE = re.compile(
    r"(?:ngrok|trycloudflare|bit\.ly|tinyurl|blogspot|herokuapp|\.(?:top|xyz|tk)(?:$|[/:?]))",
    re.IGNORECASE,
)
_KNOWN_GATEWAY_HOSTS: dict[str, tuple[str, ...]] = {
    "razorpay": ("razorpay.com", "rzp.io", "razorpay.me"),
    "stripe": ("stripe.com",),
    "payu": ("payu.in", "payumoney.com"),
    "cashfree": ("cashfree.com",),
    "phonepe_pg": ("phonepe.com", "phon.pe"),
    "paytm_pg": ("paytm.in", "paytm.com", "paytm.me"),
    "ccavenue": ("ccavenue.com",),
    "instamojo": ("instamojo.com",),
}


@dataclass(frozen=True)
class RegistryPromotionItem:
    indicator_type: IndicatorType
    canonical_value: str
    source_signal: str


@dataclass(frozen=True)
class PaymentAnalysisResult:
    """Complete Payment Intelligence output consumed by Scoring, Graph & Registry."""

    modes: tuple[str, ...]
    vpas: tuple[VPAMapping, ...]
    bank_accounts: tuple[str, ...]
    ifsc_details: tuple[IFSCDetail, ...]
    crypto_addresses: tuple[str, ...]
    payment_links: tuple[str, ...]
    qr_payloads: tuple[str, ...]
    upi_qrs: tuple[UPIPaymentURI, ...]
    ocr_extraction: OCRPaymentExtraction
    gateway_fingerprint: GatewayFingerprintResult
    beneficiary_names: tuple[str, ...]
    red_flags_triggered: tuple[str, ...]
    promotions: tuple[RegistryPromotionItem, ...]
    scoring_context: dict[str, Any]


def _detect_modes(
    *,
    text: str,
    html: str,
    vpas: list[str],
    upi_qrs: list[UPIPaymentURI],
    bank_accounts: list[str],
    ifscs: list[str],
    crypto_addresses: list[str],
    payment_links: list[str],
    gateways: GatewayFingerprintResult,
    qr_payloads: list[str] | None = None,
) -> tuple[str, ...]:
    corpus = f"{text}\n{html}"
    modes: list[str] = []

    def _add(m: str) -> None:
        if m not in modes:
            modes.append(m)

    if vpas or re.search(r"\bupi\b", corpus, re.IGNORECASE):
        _add("upi")
    if upi_qrs:
        _add("upi_qr")
    if qr_payloads or upi_qrs or re.search(r"\bqr[\s-]?code\b", corpus, re.IGNORECASE):
        _add("qr")
    if bank_accounts or ifscs or _BANK_TRANSFER_RE.search(corpus):
        _add("bank_transfer")
    if re.search(r"\b(imps|neft|rtgs)\b", corpus, re.IGNORECASE):
        _add("imps_neft_rtgs")
    if _CARD_RE.search(corpus):
        _add("card")
    if _NETBANKING_RE.search(corpus):
        _add("net_banking")
    if gateways.gateways or gateways.checkout_urls or gateways.merchant_ids:
        _add("gateway")
    if _WALLET_RE.search(corpus) or re.search(
        r"\b(?:digital wallet|mobile wallet|pay (?:by|via|with) wallet)\b", corpus, re.I
    ):
        _add("wallets")
    if crypto_addresses or re.search(
        r"\b(usdt|bitcoin|btc|trc20|erc20|crypto|cryptocurrency|virtual digital assets?)\b",
        corpus,
        re.I,
    ):
        _add("crypto")
    if _GIFT_CARD_RE.search(corpus) and (
        not _GIFT_CARD_PROMO_ONLY_RE.search(corpus) or _GIFT_CARD_DEMAND_RE.search(corpus)
    ):
        _add("gift_cards")
    if payment_links:
        _add("payment_links")
    if _INTL_RE.search(corpus):
        _add("international")
    if not modes and re.search(r"\b(pay\s+now|checkout|payment|remit|fee|deposit)\b", corpus, re.I):
        _add("other")

    return tuple(modes)


def analyze_payment(
    *,
    site_url: str,
    dom_html: str = "",
    visible_text: str = "",
    images: list[bytes] | None = None,
    har_entries: list[dict[str, Any]] | None = None,
    js_texts: list[str] | None = None,
    claimed_entity: str | None = None,
    claimed_category: str | None = None,
    historical_payment_observations: list[set[str]] | None = None,
    confirmed_unauthorised_gateway: bool = False,
    confirmed_unauthorised_gateway_source: str | None = None,
) -> PaymentAnalysisResult:
    """Analyze payment infrastructure without ever submitting forms or inputs (PAY-1..10)."""
    site_domain = (urlsplit(site_url).hostname or "").lower()
    raw_images = images or []

    # 1. QR decoding (PAY-2) & OCR extraction (PAY-3)
    qr_payloads, upi_qrs = extract_upi_qrs(raw_images, html=dom_html)
    ocr_res = analyze_payment_images_ocr(raw_images)

    # 2. Deterministic text + HTML + OCR merged extraction
    merged_text = "\n".join(filter(None, [visible_text, dom_html, ocr_res.raw_text]))
    ext = extract_indicators(merged_text)

    vpa_list: list[str] = []
    bank_accounts: list[str] = list(ocr_res.bank_accounts)
    ifscs: list[str] = list(ocr_res.ifscs)
    crypto_addrs: list[str] = []
    pay_links: list[str] = []

    for ind in ext.indicators:
        val = ind.canonical_value
        if ind.indicator_type == IndicatorType.UPI_VPA and val not in vpa_list:
            vpa_list.append(val)
        elif ind.indicator_type == IndicatorType.BANK_ACCOUNT and val not in bank_accounts:
            bank_accounts.append(val)
        elif ind.indicator_type == IndicatorType.IFSC and val not in ifscs:
            ifscs.append(val)
        elif ind.indicator_type == IndicatorType.CRYPTO_ADDRESS and val not in crypto_addrs:
            crypto_addrs.append(val)
        elif (
            ind.indicator_type == IndicatorType.PAYMENT_LINK
            or (
                ind.indicator_type == IndicatorType.URL
                and re.search(
                    r"/(?:pay|payment|checkout|deposit|donate|billing)(?:/|$|\?)",
                    val,
                    re.I,
                )
            )
        ) and val not in pay_links:
            pay_links.append(val)

    for q in upi_qrs:
        if q.pa not in vpa_list:
            vpa_list.append(q.pa)
        if q.raw_uri not in pay_links:
            pay_links.append(q.raw_uri)

    # 3. Map VPAs -> PSP/bank & validate IFSCs (PAY-4)
    vpa_mappings = tuple(map_vpa_to_psp(v) for v in vpa_list)
    ifsc_details = tuple(validate_and_enrich_ifsc(i) for i in ifscs)

    # 4. Gateway fingerprinting (PAY-5)
    gw_res = fingerprint_gateways(
        html=dom_html,
        har_entries=har_entries,
        js_texts=js_texts,
        site_domain=site_domain,
    )

    # 5. Collect beneficiary names from QR + OCR + HTML strong/personal hints
    beneficiaries: list[str] = []
    for q in upi_qrs:
        if q.pn and q.pn not in beneficiaries:
            beneficiaries.append(q.pn)
    for h in ocr_res.account_holders:
        if h not in beneficiaries:
            beneficiaries.append(h)

    modes = _detect_modes(
        text=visible_text,
        html=dom_html,
        vpas=vpa_list,
        upi_qrs=upi_qrs,
        bank_accounts=bank_accounts,
        ifscs=ifscs,
        crypto_addresses=crypto_addrs,
        payment_links=pay_links,
        gateways=gw_res,
        qr_payloads=qr_payloads,
    )

    primary_beneficiary = beneficiaries[0] if beneficiaries else ""
    personal_bank = bool(
        (bank_accounts or ifscs)
        and (
            looks_like_personal_name(primary_beneficiary)
            or "personal savings" in merged_text.lower()
            or "personal bank account" in merged_text.lower()
            or "individual" in merged_text.lower()
        )
    )
    personal_payee = looks_like_personal_name(primary_beneficiary) or personal_bank
    vpa_inconsistent = bool(
        claimed_entity and any(vpa_inconsistent_with_entity(v, claimed_entity) for v in vpa_list)
    )
    unrelated_third_party = bool(
        claimed_entity
        and (
            entity_mismatch(primary_beneficiary, claimed_entity)
            or personal_payee
            or vpa_inconsistent
        )
    )

    all_payment_ids = set(vpa_list) | set(bank_accounts) | set(crypto_addrs)
    # Historical P15 check across >=2 observation snapshots
    obs_history = list(historical_payment_observations or [])
    if all_payment_ids and (not obs_history or obs_history[-1] != all_payment_ids):
        obs_history.append(all_payment_ids)
    obs_count = len(obs_history)
    repeated_changes = False
    if obs_count >= 2:
        distinct_sets = {frozenset(s) for s in obs_history if s}
        repeated_changes = len(distinct_sets) >= 2

    # P01..P16 boolean evaluations for scoring context
    payment_id_count = len(all_payment_ids)
    info_found = bool(modes or payment_id_count or pay_links or gw_res.gateways)
    crypto_only = bool(
        "crypto" in modes
        and not any(m in modes for m in ("upi", "upi_qr", "bank_transfer", "card", "net_banking"))
    )
    qr_unidentified_beneficiary = bool(
        upi_qrs and any(not q.pn or looks_like_personal_name(q.pn) or not q.mc for q in upi_qrs)
    )
    anonymous_transfer = bool(
        "crypto" in modes
        or "gift_cards" in modes
        or (
            (bool(upi_qrs) or bool(vpa_list) or bool(bank_accounts))
            and (personal_payee or qr_unidentified_beneficiary)
        )
    )
    known_gw_hosts = {h for g in gw_res.gateways for h in _KNOWN_GATEWAY_HOSTS.get(g, ())}
    suspicious_links = any(
        _SUSP_DOMAIN_RE.search(lnk)
        or (
            (lh := (urlsplit(lnk).hostname or "").lower())
            and lh != site_domain
            and not any(lh == kh or lh.endswith("." + kh) for kh in known_gw_hosts)
        )
        for lnk in pay_links
        if not lnk.lower().startswith("upi://")
    )

    def _is_known_gateway_host(host: str) -> bool:
        lh = host.lower()
        return any(lh == kh or lh.endswith("." + kh) for kh in known_gw_hosts) or any(
            g in lh for g in gw_res.gateways
        )

    gateway_domain_mismatch = bool(
        gw_res.gateways
        and gw_res.checkout_domains
        and any(
            d != site_domain and d not in site_domain and not _is_known_gateway_host(d)
            for d in gw_res.checkout_domains
        )
    )
    payment_page_off_domain = bool(
        gw_res.checkout_domains
        and any(
            d != site_domain and d not in site_domain and not _is_known_gateway_host(d)
            for d in gw_res.checkout_domains
        )
    )
    gateway_source = (confirmed_unauthorised_gateway_source or "").strip() or None
    gateway_unauthorised = bool(confirmed_unauthorised_gateway and gateway_source)
    if gateway_unauthorised:
        gateway_unauthorised_status = "Yes"
    elif (
        confirmed_unauthorised_gateway
        or gw_res.unidentified_gateway_activity
        or (gw_res.gateways and (gateway_domain_mismatch or payment_page_off_domain))
    ):
        gateway_unauthorised_status = "Requires Verification"
    else:
        gateway_unauthorised_status = "No"
    embedded_image_or_raw = bool(
        ocr_res.bank_accounts
        or ocr_res.ifscs
        or (vpa_list and not gw_res.gateways)
        or (bank_accounts and not gw_res.gateways)
    )
    method_inconsistent = bool(
        claimed_category
        and (
            ("crypto" in modes and claimed_category != "crypto_ponzi_fraud")
            or ("gift_cards" in modes)
            or (
                personal_payee
                and claimed_category
                in {
                    "govt_scheme_impersonation",
                    "kyc_banking_phishing",
                    "customer_care_impersonation",
                }
            )
        )
    )

    distinct_vpa_roots = {
        re.sub(r"[^a-z0-9]", "", v.split("@", 1)[0].lower()) for v in vpa_list if "@" in v
    }
    multiple_unrelated_ids = (
        len(distinct_vpa_roots) >= 2
        or len(bank_accounts) >= 2
        or (len(distinct_vpa_roots) >= 1 and len(bank_accounts) >= 1 and unrelated_third_party)
    )
    ctx: dict[str, Any] = {
        "info_found": info_found,
        "modes": list(modes),
        "vpas": vpa_list,
        "vpa_found": bool(vpa_list),
        "bank_accounts": bank_accounts,
        "bank_details_found": bool(bank_accounts or ifscs),
        "crypto_addresses": crypto_addrs,
        "payment_links": pay_links,
        "payment_link_found": bool(pay_links),
        "payment_link_suspicious": suspicious_links,
        "payment_id_count": payment_id_count,
        "qr_decoded": bool(upi_qrs),
        "ocr_detected": bool(ocr_res.raw_text.strip()),
        "beneficiary_name": primary_beneficiary or None,
        "payee_known": bool(primary_beneficiary or vpa_list),
        "anonymous_transfer": anonymous_transfer,
        "personal_bank_account": personal_bank,
        "unrelated_third_party": unrelated_third_party,
        "vpa_inconsistent": vpa_inconsistent,
        "multiple_unrelated_ids": multiple_unrelated_ids,
        "gateway_activity_seen": bool(
            gw_res.gateways or gw_res.checkout_urls or gw_res.merchant_ids
        ),
        "gateways": list(gw_res.gateways),
        "gateway_domain": gw_res.checkout_domains[0] if gw_res.checkout_domains else None,
        "gateway_domains": list(gw_res.checkout_domains),
        "beneficiary_information": "Visible"
        if (primary_beneficiary or vpa_list)
        else "Not Visible",
        "gateway_identified": bool(gw_res.gateways),
        "gateway_unidentified": gw_res.unidentified_gateway_activity,
        "gateway_unauthorised": gateway_unauthorised,
        "gateway_unauthorised_status": gateway_unauthorised_status,
        "gateway_unauthorised_source": gateway_source,
        "illegal_unauthorised_gateway": gateway_unauthorised_status,
        "gateway_domain_mismatch": gateway_domain_mismatch,
        "payment_page_found": bool(gw_res.checkout_urls),
        "payment_page_off_domain": payment_page_off_domain,
        "crypto_only": crypto_only,
        "qr_unidentified_beneficiary": qr_unidentified_beneficiary,
        "method_inconsistent_with_business": method_inconsistent,
        "observation_count": obs_count,
        "repeated_identifier_changes": repeated_changes,
        "embedded_in_image_or_raw_text": embedded_image_or_raw,
    }

    triggered: list[str] = []
    checks = [
        ("P01", anonymous_transfer),
        ("P02", personal_bank),
        ("P03", unrelated_third_party),
        ("P04", vpa_inconsistent),
        ("P05", ctx["multiple_unrelated_ids"]),
        ("P06", suspicious_links),
        ("P07", gw_res.unidentified_gateway_activity),
        ("P08", ctx["gateway_unauthorised"]),
        ("P09", gateway_domain_mismatch),
        ("P10", payment_page_off_domain),
        ("P11", crypto_only),
        ("P12", "gift_cards" in modes),
        ("P13", qr_unidentified_beneficiary),
        ("P14", method_inconsistent),
        ("P15", repeated_changes),
        ("P16", embedded_image_or_raw),
    ]
    for fid, flag in checks:
        if flag:
            triggered.append(fid)

    # PAY-9 Registry promotions (pay IDs promoted to indicators linked to site & complaints)
    promo: list[RegistryPromotionItem] = []
    for v in vpa_list:
        promo.append(RegistryPromotionItem(IndicatorType.UPI_VPA, v, "payment_vpa"))
    for a in bank_accounts:
        promo.append(RegistryPromotionItem(IndicatorType.BANK_ACCOUNT, a, "payment_bank_account"))
    for i in ifscs:
        promo.append(RegistryPromotionItem(IndicatorType.IFSC, i, "payment_ifsc"))
    for c in crypto_addrs:
        promo.append(RegistryPromotionItem(IndicatorType.CRYPTO_ADDRESS, c, "payment_crypto"))
    for lnk in pay_links:
        if not lnk.lower().startswith("upi://"):
            promo.append(RegistryPromotionItem(IndicatorType.PAYMENT_LINK, lnk, "payment_link"))
    for mid in gw_res.merchant_ids:
        promo.append(RegistryPromotionItem(IndicatorType.OTHER, f"merchant:{mid}", "gateway_mid"))

    return PaymentAnalysisResult(
        modes=modes,
        vpas=vpa_mappings,
        bank_accounts=tuple(bank_accounts),
        ifsc_details=ifsc_details,
        crypto_addresses=tuple(crypto_addrs),
        payment_links=tuple(pay_links),
        qr_payloads=tuple(qr_payloads),
        upi_qrs=tuple(upi_qrs),
        ocr_extraction=ocr_res,
        gateway_fingerprint=gw_res,
        beneficiary_names=tuple(beneficiaries),
        red_flags_triggered=tuple(triggered),
        promotions=tuple(promo),
        scoring_context=ctx,
    )
