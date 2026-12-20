"""Kit Fingerprinting (favicon mmh3, DOM simhash, imagehash, JS hashes, BGE-M3) (CNT-4, CNT-5)."""

from __future__ import annotations

import base64
import hashlib
import io
import math
import os
import re
from dataclasses import dataclass
from typing import Any

import httpx
import imagehash
import mmh3
from PIL import Image
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

_TAG_TOKEN_RE = re.compile(r"<([a-z0-9]+)([^>]*)>", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z0-9_]{2,}", re.IGNORECASE)


@dataclass(frozen=True)
class KitFingerprint:
    favicon_mmh3: int | None
    dom_simhash: str
    screenshot_phash: str | None
    screenshot_dhash: str | None
    js_bundle_sha256: tuple[str, ...]
    text_embedding: list[float]


@dataclass(frozen=True)
class KnownFraudKitRecord:
    indicator_id: str
    domain: str
    fingerprint: KitFingerprint
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class SimilarSiteMatch:
    indicator_id: str
    domain: str
    similarity_score: float
    matched_signals: tuple[str, ...]
    evidence_ids: tuple[str, ...]


def compute_favicon_mmh3(favicon_bytes: bytes | None) -> int | None:
    """Compute Shodan-compatible signed 32-bit MurmurHash3 of base64 favicon."""
    if not favicon_bytes:
        return None
    b64 = base64.encodebytes(favicon_bytes)
    return int(mmh3.hash(b64))


def compute_dom_simhash(dom_html: str) -> str:
    """Compute a 64-bit structural SimHash over normalized HTML tag & class/id tokens."""
    tokens: list[str] = []
    for tag, attrs in _TAG_TOKEN_RE.findall(dom_html or ""):
        tokens.append(f"tag:{tag.lower()}")
        for m in re.findall(r'(?:class|id|name|type)\s*=\s*["\']([^"\']+)["\']', attrs, re.I):
            for w in _WORD_RE.findall(m.lower()):
                tokens.append(f"attr:{w}")
    if not tokens:
        tokens = ["empty_dom"]

    v = [0] * 64
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        h = int.from_bytes(digest, "big")
        for bit in range(64):
            if (h >> bit) & 1:
                v[bit] += 1
            else:
                v[bit] -= 1
    out = 0
    for bit in range(64):
        if v[bit] > 0:
            out |= 1 << bit
    return f"{out:016x}"


def compute_screenshot_hashes(png_bytes: bytes | None) -> tuple[str | None, str | None]:
    """Compute perceptual pHash and dHash hex strings using imagehash."""
    if not png_bytes:
        return None, None
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        return str(imagehash.phash(img)), str(imagehash.dhash(img))
    except Exception:
        return None, None


def deterministic_fallback_embedding(text: str, *, dims: int = 1024) -> list[float]:
    """Deterministic unit-norm 1024-dim feature projection when TEI is unavailable in tests."""
    vec = [0.0] * dims
    tokens = _WORD_RE.findall((text or "").lower())
    if not tokens:
        return vec
    for tok in tokens:
        h = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(h[:4], "big") % dims
        sign = 1.0 if (h[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0:
        vec = [x / norm for x in vec]
    return vec


async def embed_text_bge_m3(
    text: str,
    *,
    tei_url: str | None = None,
    dims: int = 1024,
) -> list[float]:
    """Generate 1024-dim BGE-M3 embedding via TEI, falling back safely offline."""
    endpoint = (tei_url or os.environ.get("TRACE_TEI_URL", "")).strip()
    snippet = (text or "").strip()[:4000]
    if endpoint and snippet:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.post(f"{endpoint.rstrip('/')}/embed", json={"inputs": snippet})
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, list) and data and isinstance(data[0], list):
                        vec = [float(x) for x in data[0][:dims]]
                        if len(vec) == dims:
                            return vec
        except httpx.HTTPError:
            pass
    return deterministic_fallback_embedding(snippet, dims=dims)


async def compute_kit_fingerprint(
    *,
    dom_html: str = "",
    visible_text: str = "",
    favicon_bytes: bytes | None = None,
    screenshot_bytes: bytes | None = None,
    js_blobs: list[bytes] | None = None,
    tei_url: str | None = None,
) -> KitFingerprint:
    """Compute complete multi-modal Kit Fingerprint (CNT-4)."""
    fav_hash = compute_favicon_mmh3(favicon_bytes)
    dom_sh = compute_dom_simhash(dom_html)
    phash, dhash = compute_screenshot_hashes(screenshot_bytes)
    js_hashes = tuple(sorted({hashlib.sha256(b).hexdigest() for b in (js_blobs or []) if b}))
    emb = await embed_text_bge_m3(visible_text or dom_html, tei_url=tei_url)
    return KitFingerprint(
        favicon_mmh3=fav_hash,
        dom_simhash=dom_sh,
        screenshot_phash=phash,
        screenshot_dhash=dhash,
        js_bundle_sha256=js_hashes,
        text_embedding=emb,
    )


def _hex_hamming_similarity(hex_a: str | None, hex_b: str | None) -> float:
    if not hex_a or not hex_b or len(hex_a) != len(hex_b):
        return 0.0
    try:
        xor = int(hex_a, 16) ^ int(hex_b, 16)
    except ValueError:
        return 0.0
    total_bits = len(hex_a) * 4
    return 1.0 - (xor.bit_count() / total_bits)


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (na * nb)))


def find_similar_fraud_sites(
    query: KitFingerprint,
    known_sites: list[KnownFraudKitRecord],
    *,
    threshold: float = 0.72,
    top_k: int = 5,
) -> list[SimilarSiteMatch]:
    """Nearest-neighbour search over multi-modal kit fingerprints (CNT-5)."""
    matches: list[SimilarSiteMatch] = []
    for rec in known_sites:
        ref = rec.fingerprint
        signals: list[str] = []
        weights = 0.0
        weighted_sum = 0.0

        if query.favicon_mmh3 is not None and ref.favicon_mmh3 is not None:
            weights += 0.25
            if query.favicon_mmh3 == ref.favicon_mmh3:
                weighted_sum += 0.25
                signals.append("favicon_mmh3")

        dom_sim = _hex_hamming_similarity(query.dom_simhash, ref.dom_simhash)
        weights += 0.25
        weighted_sum += 0.25 * dom_sim
        if dom_sim >= 0.80:
            signals.append("dom_simhash")

        if query.screenshot_phash and ref.screenshot_phash:
            img_sim = _hex_hamming_similarity(query.screenshot_phash, ref.screenshot_phash)
            weights += 0.20
            weighted_sum += 0.20 * img_sim
            if img_sim >= 0.80:
                signals.append("screenshot_phash")

        if query.js_bundle_sha256 and ref.js_bundle_sha256:
            overlap = set(query.js_bundle_sha256) & set(ref.js_bundle_sha256)
            weights += 0.15
            if overlap:
                weighted_sum += 0.15
                signals.append("js_bundle_sha256")

        emb_sim = _cosine_similarity(query.text_embedding, ref.text_embedding)
        if any(query.text_embedding) and any(ref.text_embedding):
            weights += 0.15
            weighted_sum += 0.15 * emb_sim
            if emb_sim >= 0.75:
                signals.append("bge_m3_embedding")

        score = round(weighted_sum / weights, 4) if weights > 0 else 0.0
        if score >= threshold:
            matches.append(
                SimilarSiteMatch(
                    indicator_id=rec.indicator_id,
                    domain=rec.domain,
                    similarity_score=score,
                    matched_signals=tuple(signals),
                    evidence_ids=rec.evidence_ids,
                )
            )

    matches.sort(key=lambda m: m.similarity_score, reverse=True)
    return matches[:top_k]


async def pgvector_nearest_neighbors(
    session: AsyncSession,
    *,
    indicator_model: Any,
    query_embedding: list[float],
    limit: int = 5,
    max_distance: float = 0.35,
) -> list[dict[str, Any]]:
    """Query PostgreSQL pgvector cosine nearest neighbours against verified fraud indicators."""
    if not any(query_embedding):
        return []
    dist_expr = indicator_model.embedding.cosine_distance(query_embedding)
    stmt = (
        select(
            indicator_model.id,
            indicator_model.canonical_value,
            dist_expr.label("distance"),
        )
        .where(
            indicator_model.embedding.is_not(None),
            indicator_model.registry_status.in_(["blacklisted", "previously_actioned"]),
        )
        .order_by(dist_expr)
        .limit(limit)
    )
    rows = (await session.execute(stmt)).all()
    return [
        {
            "indicator_id": str(row.id),
            "canonical_value": str(row.canonical_value),
            "similarity_score": round(max(0.0, 1.0 - float(row.distance)), 4),
        }
        for row in rows
        if float(row.distance) <= max_distance
    ]
