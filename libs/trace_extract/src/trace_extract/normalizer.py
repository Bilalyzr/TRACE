"""Idempotent text normalisation, de-obfuscation, Tamil numeral folding, and Tanglish helper."""

from __future__ import annotations

import re
import unicodedata

# Zero-width & soft-hyphen characters commonly inserted to evade regexes
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad]")

# Tamil digits (U+0BE6..U+0BEF) -> ASCII '0'..'9'
_TAMIL_DIGITS_MAP = str.maketrans("௦௧௨௩௪௫௬௭௮௯", "0123456789")

# Obfuscation patterns
_HXXP_RE = re.compile(r"\bh([x*]{2}|xx)p(s?)://", re.IGNORECASE)
_DOT_BRACKET_RE = re.compile(
    r"\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})\s*", re.IGNORECASE
)
_WORD_DOT_RE = re.compile(r"(?<=[a-zA-Z0-9-])\s+dot\s+(?=[a-zA-Z0-9-])", re.IGNORECASE)
_AT_BRACKET_RE = re.compile(r"\s*(?:\[@\]|\(@\)|\{@\}|\[at\]|\(at\))\s*", re.IGNORECASE)
_COLON_BRACKET_RE = re.compile(r"\s*(?:\[:\]|\(:\)|\[colon\])\s*", re.IGNORECASE)
_SPACED_DIGITS_RE = re.compile(r"(?<!\d)(\d(?:[ \t-]+\d){8,17})(?!\d)")
_MULTI_WS_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")

# Lightweight deterministic Tanglish phonetic/keyword normaliser (IndicXlit-compatible helper)
_TANGLISH_LEXICON: dict[str, str] = {
    "panam": "money",
    "kaasu": "money",
    "kadan": "loan",
    "vangi": "bank",
    "mosadi": "fraud",
    "emaatru": "scam",
    "kattanam": "fee",
    "seluthu": "pay",
    "anuppu": "send",
    "laabam": "profit",
    "mudalidu": "investment",
    "velai": "job",
    "velaivaippu": "recruitment",
    "parisu": "prize",
    "thodarbu": "contact",
    "udavi": "helpdesk",
    "kanakku": "account",
    "urimam": "kyc",
    "kaipesi": "mobile",
}
_TANGLISH_WORD_RE = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _TANGLISH_LEXICON) + r")\b",
    re.IGNORECASE,
)


def _compact_spaced_digits(match: re.Match[str]) -> str:
    raw = match.group(1)
    # Only collapse single-digit spaced sequences (e.g. "9 8 7 6 5 4 3 2 1 0")
    parts = re.split(r"[ \t-]+", raw)
    if all(len(p) == 1 for p in parts):
        return "".join(parts)
    return raw


def normalize_text(text: str) -> str:
    """Normalize text deterministically and idempotently (EXT-1).

    Guarantees normalize_text(normalize_text(x)) == normalize_text(x).
    """
    if not text:
        return ""

    # 1. Unicode NFKC (folds full-width ASCII & compatibility forms)
    out = unicodedata.normalize("NFKC", text)
    # 2. Strip zero-width evasion characters
    out = _ZERO_WIDTH_RE.sub("", out)
    # 3. Tamil numerals -> ASCII digits
    out = out.translate(_TAMIL_DIGITS_MAP)
    # 4. De-obfuscate schemes, dots, ats, colons
    out = _HXXP_RE.sub(lambda m: f"http{m.group(2).lower()}://", out)
    out = _DOT_BRACKET_RE.sub(".", out)
    out = _WORD_DOT_RE.sub(".", out)
    out = _AT_BRACKET_RE.sub("@", out)
    out = _COLON_BRACKET_RE.sub(":", out)
    # 5. Collapse spaced individual digits ("9 8 7 6 5 4 3 2 1 0" -> "9876543210")
    out = _SPACED_DIGITS_RE.sub(_compact_spaced_digits, out)
    # 6. Normalize whitespace idempotently
    out = "\n".join(_MULTI_WS_RE.sub(" ", line).strip() for line in out.splitlines())
    out = _MULTI_NL_RE.sub("\n\n", out).strip()
    return out


def transliterate_tanglish(text: str) -> str:
    """Normalize common Tanglish cyber-fraud terms to canonical English equivalents."""
    norm = normalize_text(text)
    if not norm:
        return ""
    return _TANGLISH_WORD_RE.sub(
        lambda m: f"{m.group(0)} [{_TANGLISH_LEXICON[m.group(1).lower()]}]",
        norm,
    )
