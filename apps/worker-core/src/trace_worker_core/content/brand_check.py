"""Brand, logo/emblem visual similarity (OpenCV + Qwen-VL) & domain consistency (CNT-2, CNT-3)."""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import cv2
import numpy as np
import yaml
from pydantic import BaseModel, ConfigDict

from trace_agents import LLMClientProtocol

_SVG_EMBLEM_RE = re.compile(
    r"<svg[^>]*>.*?(?:emblem|polygon|crest|govt|seal).*?</svg>", re.IGNORECASE | re.DOTALL
)


class VLMBrandCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claimed_brand_or_govt: str | None = None
    emblem_or_logo_present: bool = False
    branding_domain_inconsistent: bool = False


@dataclass(frozen=True)
class WatchlistBrand:
    brand: str
    category: str
    domains: tuple[str, ...]


@dataclass(frozen=True)
class BrandConsistencyResult:
    matched_brand: str | None
    brand_category: str | None
    official_domains: tuple[str, ...]
    emblem_detected: bool
    logo_similarity_score: float
    branding_domain_inconsistent: bool
    fake_institutional_identity: bool


@lru_cache(maxsize=4)
def load_watchlist_brands(config_path: str | None = None) -> tuple[WatchlistBrand, ...]:
    candidates = [
        Path(config_path) if config_path else None,
        Path("config/whitelists/brand_watchlist.yaml"),
        Path(__file__).resolve().parents[5] / "config" / "whitelists" / "brand_watchlist.yaml",
    ]
    for p in candidates:
        if p is not None and p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            out: list[WatchlistBrand] = []
            for entry in data.get("brands", []):
                if isinstance(entry, dict):
                    out.append(
                        WatchlistBrand(
                            brand=str(entry.get("brand", "")),
                            category=str(entry.get("category", "other")),
                            domains=tuple(str(d).lower() for d in entry.get("domains", [])),
                        )
                    )
            return tuple(out)
    return ()


def compute_image_similarity(img_a: bytes, img_b: bytes) -> float:
    """Compute OpenCV HSV color histogram + normalized correlation similarity in [0.0, 1.0]."""
    arr_a = np.frombuffer(img_a, dtype=np.uint8)
    arr_b = np.frombuffer(img_b, dtype=np.uint8)
    dec_a = cv2.imdecode(arr_a, cv2.IMREAD_COLOR)
    dec_b = cv2.imdecode(arr_b, cv2.IMREAD_COLOR)
    if dec_a is None or dec_b is None:
        return 0.0

    hsv_a = cv2.cvtColor(dec_a, cv2.COLOR_BGR2HSV)
    hsv_b = cv2.cvtColor(dec_b, cv2.COLOR_BGR2HSV)
    hist_a = cv2.calcHist([hsv_a], [0, 1], None, [32, 32], [0, 180, 0, 256])
    hist_b = cv2.calcHist([hsv_b], [0, 1], None, [32, 32], [0, 180, 0, 256])
    cv2.normalize(hist_a, hist_a, 0, 1, cv2.NORM_MINMAX)
    cv2.normalize(hist_b, hist_b, 0, 1, cv2.NORM_MINMAX)
    corr = float(cv2.compareHist(hist_a, hist_b, cv2.HISTCMP_CORREL))
    return round(max(0.0, min(1.0, (corr + 1.0) / 2.0)), 4)


async def check_brand_consistency(
    *,
    site_url: str,
    dom_html: str = "",
    visible_text: str = "",
    title: str = "",
    claimed_entity: str | None = None,
    claimed_brand_category: str | None = None,
    screenshot_bytes: bytes | None = None,
    reference_logos: dict[str, bytes] | None = None,
    vlm_client: LLMClientProtocol | None = None,
) -> BrandConsistencyResult:
    """Compare claimed brand/government identity & visuals against domain/payee (CNT-2, CNT-3)."""
    domain = (urlsplit(site_url).hostname or "").lower()
    corpus = f"{title}\n{visible_text}\n{claimed_entity or ''}".lower()
    brands = load_watchlist_brands()

    matched_brand: str | None = None
    brand_cat: str | None = claimed_brand_category
    official_domains: tuple[str, ...] = ()

    _generic_tokens = {
        "bank",
        "india",
        "indian",
        "govt",
        "government",
        "state",
        "national",
        "portal",
        "tax",
        "income",
        "upi",
        "service",
        "services",
        "official",
        "online",
        "pay",
        "payment",
    }
    for wb in brands:
        tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9]{3,}", wb.brand)]
        aliases = {wb.brand.lower(), *(t for t in tokens if t not in _generic_tokens)}
        if "state bank of india" in wb.brand.lower():
            aliases.update({"sbi", "yono"})
        if any(re.search(rf"\b{re.escape(a)}\b", corpus) for a in aliases):
            matched_brand = wb.brand
            brand_cat = wb.category
            official_domains = wb.domains
            break

    emblem_detected = bool(_SVG_EMBLEM_RE.search(dom_html))

    logo_sim = 0.0
    if screenshot_bytes and reference_logos:
        for brand_name, ref_img in reference_logos.items():
            sim = compute_image_similarity(screenshot_bytes, ref_img)
            if sim > logo_sim:
                logo_sim = sim
                if sim >= 0.85 and not matched_brand:
                    matched_brand = brand_name

    if vlm_client is not None and screenshot_bytes:
        with contextlib.suppress(Exception):
            resp = await vlm_client.generate_json(
                system_prompt=(
                    "Check if screenshot displays a government/bank emblem mismatched to domain."
                ),
                user_prompt=json.dumps({"domain": domain, "title": title}),
                json_schema=VLMBrandCheck.model_json_schema(),
                schema_name="vlm_brand_check",
            )
            vlm = VLMBrandCheck.model_validate_json(resp.content)
            emblem_detected = emblem_detected or vlm.emblem_or_logo_present
            if not matched_brand and vlm.claimed_brand_or_govt:
                matched_brand = vlm.claimed_brand_or_govt

    domain_matches_official = any(
        domain == od or domain.endswith(f".{od}") for od in official_domains
    )
    is_gov_or_bank_claim = brand_cat in {"bank", "government", "payments"} or emblem_detected
    branding_inconsistent = bool(
        (official_domains and not domain_matches_official)
        or (
            is_gov_or_bank_claim
            and not domain.endswith((".gov.in", ".nic.in"))
            and not domain_matches_official
        )
    )
    fake_institutional = bool(is_gov_or_bank_claim and branding_inconsistent)

    return BrandConsistencyResult(
        matched_brand=matched_brand or claimed_entity,
        brand_category=brand_cat,
        official_domains=official_domains,
        emblem_detected=emblem_detected,
        logo_similarity_score=logo_sim,
        branding_domain_inconsistent=branding_inconsistent,
        fake_institutional_identity=fake_institutional,
    )
