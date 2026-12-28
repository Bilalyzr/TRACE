"""High-speed deterministic indicator extractor across all 18 indicator types."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from trace_domain import IndicatorType
from trace_extract.language import detect_narrative_language
from trace_extract.normalizer import normalize_text, transliterate_tanglish
from trace_extract.validators import (
    canonicalize_indicator,
    is_synthetic_fixture_email,
    load_psp_handles,
)

# Compiled regex patterns for fast single-pass extraction (< 5ms/complaint)
_URL_RE = re.compile(r"https?://[^\s<>'\"`\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)\b",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_AT_TOKEN_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\b")
_PHONE_RE = re.compile(r"(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b|\+\d{1,3}[\s-]?\d{6,12}\b")
_IFSC_RE = re.compile(r"\b[A-Za-z]{4}0[A-Za-z0-9]{6}\b")
_BANK_ACCT_CTX_RE = re.compile(
    r"(?:a/c|acct|account|bank|neft|imps|rtgs|கணக்கு)[^\d]{0,20}(\d{9,18})\b",
    re.IGNORECASE,
)
_BTC_RE = re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,59})\b")
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_TRC_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
_TG_RE = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/[A-Za-z0-9_]{4,64}", re.IGNORECASE)
_WA_RE = re.compile(
    r"(?:https?://)?(?:wa\.me/\d{10,15}|api\.whatsapp\.com/send\?phone=\d{10,15}|chat\.whatsapp\.com/[A-Za-z0-9]{8,32})",
    re.IGNORECASE,
)
_IG_RE = re.compile(r"(?:https?://)?(?:www\.)?instagram\.com/[A-Za-z0-9._]{2,64}", re.IGNORECASE)
_FB_RE = re.compile(r"(?:https?://)?(?:www\.)?(?:facebook|fb)\.com/[A-Za-z0-9._/-]{2,80}", re.I)
_X_RE = re.compile(r"(?:https?://)?(?:www\.)?(?:x|twitter)\.com/[A-Za-z0-9_]{1,50}", re.IGNORECASE)
_YT_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:youtube\.com/(?:@[A-Za-z0-9_.-]+|channel/[A-Za-z0-9_-]+|c/[A-Za-z0-9_-]+)|youtu\.be/[A-Za-z0-9_-]+)",
    re.IGNORECASE,
)
_PAYLINK_RE = re.compile(
    r"(?:upi://pay\?[^\s'\"<>]+|(?:https?://)?(?:rzp\.io|razorpay\.me|paytm\.me|phon\.pe)/[^\s'\"<>]+)",
    re.IGNORECASE,
)
_APK_RE = re.compile(
    r"(?:play\.google\.com/store/apps/details\?id=[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}|\b[a-z0-9_-]+\.apk\b)",
    re.IGNORECASE,
)


_TG_CTX_RE = re.compile(
    r"\btelegram(?:\s+(?:id|channel|group|handle|user(?:name)?))?\s*[:@-]\s*@?([A-Za-z0-9_]{4,64})",
    re.IGNORECASE,
)
_IG_CTX_RE = re.compile(
    r"\binstagram(?:\s+(?:id|handle|page|profile))?\s*[:@-]\s*@?([A-Za-z0-9._]{2,64})",
    re.IGNORECASE,
)
_WA_CTX_RE = re.compile(
    r"\bwhatsapp(?:\s+(?:no|number|id|link))?\s*[:-]\s*(\+?\d{10,15})",
    re.IGNORECASE,
)
_FB_CTX_RE = re.compile(
    r"\bfacebook(?:\s+(?:id|page|profile|handle))?\s*[:@-]\s*@?([A-Za-z0-9._-]{3,64})",
    re.IGNORECASE,
)
_X_CTX_RE = re.compile(
    r"\b(?:twitter|x\s+handle)\s*[:@-]\s*@?([A-Za-z0-9_]{1,50})",
    re.IGNORECASE,
)
_YT_CTX_RE = re.compile(
    r"\byoutube(?:\s+(?:channel|handle|id))?\s*[:@-]\s*(@[A-Za-z0-9_.-]{3,64})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ExtractedIndicator:
    """Validated and canonicalised indicator extracted from text."""

    indicator_type: IndicatorType
    raw_value: str
    canonical_value: str
    span_start: int | None = None
    span_end: int | None = None


@dataclass(frozen=True)
class ExtractionResult:
    """Complete deterministic extraction & language output for a narrative."""

    normalized_text: str
    tanglish_normalized: str
    language: str
    indicators: tuple[ExtractedIndicator, ...]
    duration_ms: float


def extract_indicators(
    text: str,
    *,
    psp_handles: frozenset[str] | None = None,
    include_tanglish: bool = True,
) -> ExtractionResult:
    """Normalize, tag language, extract, and validate indicators deterministically."""
    t0 = time.perf_counter()
    norm = normalize_text(text)
    tanglish = transliterate_tanglish(norm) if include_tanglish else norm
    language = detect_narrative_language(norm)

    if not norm:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ExtractionResult(
            normalized_text="",
            tanglish_normalized="",
            language=language,
            indicators=(),
            duration_ms=elapsed,
        )

    handles = psp_handles if psp_handles is not None else load_psp_handles()
    found: dict[tuple[IndicatorType, str], ExtractedIndicator] = {}

    def _add(
        itype: IndicatorType,
        raw: str,
        span_start: int | None = None,
        span_end: int | None = None,
    ) -> None:
        canon = canonicalize_indicator(itype, raw, psp_handles=handles)
        if canon is not None:
            key = (itype, canon)
            if key not in found:
                found[key] = ExtractedIndicator(
                    indicator_type=itype,
                    raw_value=raw,
                    canonical_value=canon,
                    span_start=span_start,
                    span_end=span_end,
                )

    lower = norm.lower()
    if (
        "upi://" in lower
        or "rzp.io" in lower
        or "razorpay.me" in lower
        or "paytm.me" in lower
        or "phon.pe" in lower
    ):
        for m in _PAYLINK_RE.finditer(norm):
            _add(IndicatorType.PAYMENT_LINK, m.group(0), m.start(), m.end())
    if "play.google.com" in lower or ".apk" in lower:
        for m in _APK_RE.finditer(norm):
            _add(IndicatorType.APP_PACKAGE, m.group(0), m.start(), m.end())
    if "t.me/" in lower or "telegram.me/" in lower:
        for m in _TG_RE.finditer(norm):
            _add(IndicatorType.TELEGRAM, m.group(0), m.start(), m.end())
    if "telegram" in lower:
        for m in _TG_CTX_RE.finditer(norm):
            _add(IndicatorType.TELEGRAM, f"https://t.me/{m.group(1)}", m.start(), m.end())
    if "wa.me/" in lower or "whatsapp.com/" in lower:
        for m in _WA_RE.finditer(norm):
            _add(IndicatorType.WHATSAPP, m.group(0), m.start(), m.end())
    if "whatsapp" in lower:
        for m in _WA_CTX_RE.finditer(norm):
            digits = re.sub(r"\D", "", m.group(1))
            if 10 <= len(digits) <= 15:
                _add(IndicatorType.WHATSAPP, f"https://wa.me/{digits}", m.start(), m.end())
    if "instagram.com/" in lower:
        for m in _IG_RE.finditer(norm):
            _add(IndicatorType.INSTAGRAM, m.group(0), m.start(), m.end())
    if "instagram" in lower:
        for m in _IG_CTX_RE.finditer(norm):
            _add(
                IndicatorType.INSTAGRAM,
                f"https://instagram.com/{m.group(1)}",
                m.start(),
                m.end(),
            )
    if "facebook.com/" in lower or "fb.com/" in lower:
        for m in _FB_RE.finditer(norm):
            _add(IndicatorType.FACEBOOK, m.group(0), m.start(), m.end())
    if "facebook" in lower:
        for m in _FB_CTX_RE.finditer(norm):
            _add(IndicatorType.FACEBOOK, f"https://facebook.com/{m.group(1)}", m.start(), m.end())
    if "x.com/" in lower or "twitter.com/" in lower:
        for m in _X_RE.finditer(norm):
            _add(IndicatorType.X_HANDLE, m.group(0), m.start(), m.end())
    if "twitter" in lower or "x handle" in lower:
        for m in _X_CTX_RE.finditer(norm):
            _add(IndicatorType.X_HANDLE, f"https://x.com/{m.group(1)}", m.start(), m.end())
    if "youtube.com/" in lower or "youtu.be/" in lower:
        for m in _YT_RE.finditer(norm):
            _add(IndicatorType.YOUTUBE, m.group(0), m.start(), m.end())
    if "youtube" in lower:
        for m in _YT_CTX_RE.finditer(norm):
            _add(IndicatorType.YOUTUBE, f"https://youtube.com/{m.group(1)}", m.start(), m.end())

    if "http://" in lower or "https://" in lower:
        for m in _URL_RE.finditer(norm):
            raw_url = m.group(0)
            _add(IndicatorType.URL, raw_url, m.start(), m.end())
            _add(IndicatorType.DOMAIN, raw_url, m.start(), m.end())

    if "." in norm:
        for m in _DOMAIN_RE.finditer(norm):
            _add(IndicatorType.DOMAIN, m.group(0), m.start(), m.end())
        for m in _IP_RE.finditer(norm):
            _add(IndicatorType.IP, m.group(0), m.start(), m.end())

    if "@" in norm:
        for m in _AT_TOKEN_RE.finditer(norm):
            token = m.group(0)
            if is_synthetic_fixture_email(token):
                _add(IndicatorType.EMAIL, token, m.start(), m.end())
            elif "." not in token.split("@", 1)[1]:
                _add(IndicatorType.UPI_VPA, token, m.start(), m.end())
            else:
                _add(IndicatorType.EMAIL, token, m.start(), m.end())

    for m in _PHONE_RE.finditer(norm):
        _add(IndicatorType.PHONE, m.group(0), m.start(), m.end())

    for m in _IFSC_RE.finditer(norm):
        _add(IndicatorType.IFSC, m.group(0), m.start(), m.end())

    for m in _BANK_ACCT_CTX_RE.finditer(norm):
        _add(IndicatorType.BANK_ACCOUNT, m.group(1), m.start(1), m.end(1))

    if "0x" in lower:
        for m in _ETH_RE.finditer(norm):
            _add(IndicatorType.CRYPTO_ADDRESS, m.group(0), m.start(), m.end())
    for m in _BTC_RE.finditer(norm):
        _add(IndicatorType.CRYPTO_ADDRESS, m.group(0), m.start(), m.end())
    if "T" in norm:
        for m in _TRC_RE.finditer(norm):
            _add(IndicatorType.CRYPTO_ADDRESS, m.group(0), m.start(), m.end())

    elapsed = (time.perf_counter() - t0) * 1000.0
    return ExtractionResult(
        normalized_text=norm,
        tanglish_normalized=tanglish,
        language=language,
        indicators=tuple(found.values()),
        duration_ms=elapsed,
    )
