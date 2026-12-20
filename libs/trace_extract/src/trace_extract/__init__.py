"""TRACE text normalisers, extractors, language detection, and lookalike detection."""

from trace_extract.extractor import ExtractedIndicator, ExtractionResult, extract_indicators
from trace_extract.language import detect_narrative_language
from trace_extract.lookalike import (
    HomoglyphResult,
    LookalikeEngine,
    LookalikeMatch,
    WatchlistBrand,
    inspect_homoglyphs,
    load_brand_watchlist,
)
from trace_extract.normalizer import normalize_text, transliterate_tanglish
from trace_extract.validators import (
    canonicalize_indicator,
    is_valid_btc_bech32,
    is_valid_eth_eip55,
    keccak256,
    load_ifsc_bank_prefixes,
    load_psp_handles,
)

__version__ = "0.1.0"

__all__ = [
    "ExtractedIndicator",
    "ExtractionResult",
    "HomoglyphResult",
    "LookalikeEngine",
    "LookalikeMatch",
    "WatchlistBrand",
    "__version__",
    "canonicalize_indicator",
    "detect_narrative_language",
    "extract_indicators",
    "inspect_homoglyphs",
    "is_valid_btc_bech32",
    "is_valid_eth_eip55",
    "keccak256",
    "load_brand_watchlist",
    "load_ifsc_bank_prefixes",
    "load_psp_handles",
    "normalize_text",
    "transliterate_tanglish",
]
