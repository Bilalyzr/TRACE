"""Lookalike & Variant Detection Engine (M5: LKA-1 to LKA-6)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dnstwist
import idna
import yaml
from confusable_homoglyphs import confusables
from rapidfuzz import fuzz

HIGH_ABUSE_TLDS = (
    "in",
    "co.in",
    "org.in",
    "com",
    "net",
    "org",
    "info",
    "xyz",
    "top",
    "vip",
    "app",
    "online",
    "site",
    "club",
)


@dataclass(frozen=True)
class WatchlistBrand:
    brand: str
    category: str
    domain: str


@dataclass(frozen=True)
class HomoglyphResult:
    original: str
    decoded_idn: str
    skeleton: str
    is_confusable: bool
    details: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class LookalikeMatch:
    candidate_domain: str
    target_brand: str
    target_domain: str
    similarity_score: float
    signals: tuple[str, ...]


def load_brand_watchlist(path: str | Path | None = None) -> list[WatchlistBrand]:
    candidates = [
        Path(path) if path else None,
        Path("config/whitelists/brand_watchlist.yaml"),
        Path(__file__).resolve().parents[4] / "config" / "whitelists" / "brand_watchlist.yaml",
    ]
    for p in candidates:
        if p is not None and p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            out: list[WatchlistBrand] = []
            for item in data.get("brands", []):
                brand = str(item["brand"])
                cat = str(item.get("category", "other"))
                for dom in item.get("domains", []):
                    out.append(WatchlistBrand(brand=brand, category=cat, domain=str(dom).lower()))
            return out
    return [
        WatchlistBrand(brand="State Bank of India", category="bank", domain="sbi.co.in"),
        WatchlistBrand(brand="HDFC Bank", category="bank", domain="hdfcbank.com"),
    ]


def _split_label_and_tld(domain: str) -> tuple[str, str]:
    parts = domain.lower().strip().split(".", 1)
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], parts[1]


def inspect_homoglyphs(domain: str) -> HomoglyphResult:
    """Decode punycode IDN labels and detect Unicode TR39 homoglyphs (LKA-3)."""
    cleaned = domain.strip().lower()
    decoded = cleaned
    if "xn--" in cleaned:
        try:
            decoded = idna.decode(cleaned)
        except idna.IDNAError:
            decoded = cleaned

    found = confusables.is_confusable(decoded, preferred_aliases=["LATIN"])
    details: tuple[dict[str, Any], ...] = tuple(found) if isinstance(found, list) else ()

    # Build ASCII skeleton by replacing confusable chars with first Latin mapping
    char_map: dict[str, str] = {}
    for entry in details:
        ch = str(entry.get("character", ""))
        homoglyphs = entry.get("homoglyphs") or []
        if ch and homoglyphs:
            char_map[ch] = str(homoglyphs[0].get("c", ch)).lower()

    skeleton = "".join(char_map.get(c, c) for c in decoded).lower()
    return HomoglyphResult(
        original=cleaned,
        decoded_idn=decoded,
        skeleton=skeleton,
        is_confusable=bool(details),
        details=details,
    )


class LookalikeEngine:
    """Proactive & reactive lookalike domain detector against the Brand Watchlist."""

    def __init__(self, watchlist: list[WatchlistBrand] | None = None) -> None:
        self.watchlist = watchlist if watchlist is not None else load_brand_watchlist()
        self._watchlist_domains = {w.domain for w in self.watchlist}
        self._variant_cache: dict[str, set[str]] = {}

    def generate_variants(self, domain: str, *, max_variants: int = 300) -> list[str]:
        """Generate TLD-swap and dnstwist typo/homoglyph permutations (LKA-1, LKA-2)."""
        base = domain.strip().lower()
        variants: dict[str, None] = {}

        label, tld = _split_label_and_tld(base)
        for alt_tld in HIGH_ABUSE_TLDS:
            if alt_tld != tld:
                variants[f"{label}.{alt_tld}"] = None

        fuzzer = dnstwist.Fuzzer(base)
        fuzzer.generate()
        for entry in fuzzer.domains:
            dom = str(entry.get("domain", "")).lower()
            if dom and dom != base:
                variants[dom] = None
            if len(variants) >= max_variants:
                break

        return list(variants.keys())[:max_variants]

    def _get_variants_for(self, target_domain: str) -> set[str]:
        cached = self._variant_cache.get(target_domain)
        if cached is None:
            cached = set(self.generate_variants(target_domain, max_variants=500))
            self._variant_cache[target_domain] = cached
        return cached

    def generate_watchlist_permutations(self, *, max_per_brand: int = 250) -> dict[str, list[str]]:
        """Proactively generate permutations across the entire brand watchlist (LKA-6)."""
        return {
            item.domain: self.generate_variants(item.domain, max_variants=max_per_brand)
            for item in self.watchlist
        }

    def check_domain(
        self, candidate_domain: str, *, threshold: float = 78.0
    ) -> list[LookalikeMatch]:
        """Evaluate a candidate domain for lookalike impersonation (LKA-1..LKA-4)."""
        cand = candidate_domain.strip().lower()
        if not cand or cand in self._watchlist_domains:
            return []

        homo = inspect_homoglyphs(cand)
        cand_label, cand_tld = _split_label_and_tld(homo.skeleton)
        matches: list[LookalikeMatch] = []

        for item in self.watchlist:
            signals: list[str] = []
            target_label, target_tld = _split_label_and_tld(item.domain)

            if cand_label == target_label and cand_tld != target_tld:
                signals.append("tld_variation")

            if homo.is_confusable and (
                homo.skeleton == item.domain or fuzz.ratio(homo.skeleton, item.domain) >= threshold
            ):
                signals.append("homoglyph_idn")

            if cand in self._get_variants_for(item.domain):
                signals.append("dnstwist_permutation")

            sim_full = fuzz.ratio(homo.skeleton, item.domain)
            sim_label = fuzz.ratio(cand_label, target_label)
            best_sim = max(sim_full, sim_label)
            if best_sim >= threshold:
                signals.append("fuzzy_similarity")

            if signals:
                matches.append(
                    LookalikeMatch(
                        candidate_domain=cand,
                        target_brand=item.brand,
                        target_domain=item.domain,
                        similarity_score=round(float(best_sim), 2),
                        signals=tuple(dict.fromkeys(signals)),
                    )
                )

        matches.sort(key=lambda m: m.similarity_score, reverse=True)
        return matches
