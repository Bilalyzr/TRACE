"""Offline language tagging via lingua-py (EXT-8): tamil, english, mixed, other."""

from __future__ import annotations

import re
from functools import lru_cache

from lingua import Language, LanguageDetector, LanguageDetectorBuilder

_TAMIL_SCRIPT_RE = re.compile(r"[\u0B80-\u0BFF]")
_URL_EMAIL_TOKEN_RE = re.compile(
    r"https?://\S+|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\b|\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b",
    re.IGNORECASE,
)
_TECH_ACRONYMS = frozenset(
    {"upi", "otp", "kyc", "ifsc", "sms", "apk", "atm", "neft", "imps", "rtgs", "pan", "pdf", "id"}
)
_LATIN_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_TANGLISH_CUES = frozenset(
    {
        "panam",
        "kadan",
        "vangi",
        "mosadi",
        "kattanam",
        "seluthu",
        "laabam",
        "mudalidu",
        "velaivaippu",
        "parisu",
        "thodarbu",
        "kanakku",
        "ketanga",
        "kettanga",
        "anuppu",
        "anuppunga",
        "pannunga",
        "panniten",
        "koduthen",
        "irukku",
        "solli",
        "venum",
    }
)


@lru_cache(maxsize=1)
def _get_detector() -> LanguageDetector:
    return LanguageDetectorBuilder.from_languages(
        Language.ENGLISH,
        Language.TAMIL,
        Language.HINDI,
    ).build()


def detect_narrative_language(text: str) -> str:
    """Tag narrative language as 'tamil', 'english', 'mixed', or 'other'."""
    stripped = text.strip()
    if not stripped:
        return "other"

    prose = _URL_EMAIL_TOKEN_RE.sub(" ", stripped)
    has_tamil_script = bool(_TAMIL_SCRIPT_RE.search(prose))
    latin_words = [
        w.lower() for w in _LATIN_WORD_RE.findall(prose) if w.lower() not in _TECH_ACRONYMS
    ]
    has_tanglish = any(w in _TANGLISH_CUES for w in latin_words)

    if has_tamil_script and len(latin_words) >= 3:
        return "mixed"
    if has_tamil_script:
        return "tamil"
    if has_tanglish and len(latin_words) >= 2:
        return "mixed"

    detected = _get_detector().detect_language_of(stripped)
    if detected == Language.TAMIL:
        return "tamil"
    if detected == Language.ENGLISH:
        return "english"
    if detected == Language.HINDI:
        return "other"
    return "english" if len(latin_words) >= 2 else "other"
