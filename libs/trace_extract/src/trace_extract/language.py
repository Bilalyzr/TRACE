"""Offline language tagging via lingua-py (EXT-8): tamil, english, mixed, other."""

from __future__ import annotations

import re
from functools import lru_cache

from lingua import Language, LanguageDetector, LanguageDetectorBuilder

_TAMIL_SCRIPT_RE = re.compile(r"[\u0B80-\u0BFF]")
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

    has_tamil_script = bool(_TAMIL_SCRIPT_RE.search(stripped))
    latin_words = [w.lower() for w in _LATIN_WORD_RE.findall(stripped)]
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
