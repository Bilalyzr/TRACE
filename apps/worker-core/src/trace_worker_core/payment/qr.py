"""QR code decoding (zxing-cpp with pyzbar & OpenCV fallbacks) and upi://pay parser (PAY-2)."""

from __future__ import annotations

import contextlib
import html
import io
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote_plus, urlsplit

import cv2
import numpy as np
import zxingcpp
from PIL import Image

_UPI_URI_RE = re.compile(r"upi://pay\?[^\s'\"<>]+", re.IGNORECASE)


@dataclass(frozen=True)
class UPIPaymentURI:
    """Parsed fields from a decoded upi://pay URI (PAY-2)."""

    raw_uri: str
    pa: str  # Payee VPA
    pn: str | None = None  # Payee Name
    mc: str | None = None  # Merchant Category Code
    am: str | None = None  # Transaction Amount
    cu: str | None = None  # Currency
    tn: str | None = None  # Transaction Note


def parse_upi_uri(uri: str) -> UPIPaymentURI | None:
    """Parse a `upi://pay?...` string into structured payee & amount fields."""
    raw = html.unescape(uri.strip()).rstrip(".,;<>\"'")
    if not raw.lower().startswith("upi://pay"):
        return None
    parts = urlsplit(raw)
    qs = parse_qs(parts.query, keep_blank_values=False)
    pa = (qs.get("pa", [""])[0] or "").strip().lower()
    if not pa:
        return None

    def _first(key: str) -> str | None:
        val = qs.get(key, [""])[0]
        return unquote_plus(val).strip() if val else None

    return UPIPaymentURI(
        raw_uri=raw,
        pa=pa,
        pn=_first("pn"),
        mc=_first("mc"),
        am=_first("am"),
        cu=_first("cu"),
        tn=_first("tn"),
    )


def decode_qr_codes(images: list[bytes]) -> list[str]:
    """Decode QR payloads from image/screenshot bytes using zxing-cpp, pyzbar, and OpenCV."""
    decoded: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        cleaned = val.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            decoded.append(cleaned)

    for raw in images:
        if not raw:
            continue
        pil_img: Image.Image | None = None
        with contextlib.suppress(Exception):
            pil_img = Image.open(io.BytesIO(raw)).convert("RGB")
        if pil_img is None:
            continue

        # 1. Primary: zxing-cpp (fast Apache-2.0 C++ decoder)
        with contextlib.suppress(Exception):
            for hit in zxingcpp.read_barcodes(pil_img):
                if getattr(hit, "text", None):
                    _add(str(hit.text))

        # 2. Fallback: pyzbar (when system libzbar is present)
        with contextlib.suppress(Exception):
            from pyzbar.pyzbar import decode as zbar_decode

            for item in zbar_decode(pil_img):
                if getattr(item, "data", None):
                    _add(bytes(item.data).decode("utf-8", errors="ignore"))

        # 3. Secondary fallback: OpenCV QRCodeDetector
        with contextlib.suppress(Exception):
            arr = np.asarray(pil_img)
            detector = cv2.QRCodeDetector()
            val, _, _ = detector.detectAndDecode(arr)
            if val:
                _add(str(val))

    return decoded


def extract_upi_qrs(
    images: list[bytes],
    *,
    html: str = "",
    raw_uris: list[str] | None = None,
) -> tuple[list[str], list[UPIPaymentURI]]:
    """Decode QR payloads from images and parse any embedded/HTML `upi://pay` URIs."""
    qr_payloads = decode_qr_codes(images)
    candidates: list[str] = [*qr_payloads, *(raw_uris or [])]
    if html:
        candidates.extend(_UPI_URI_RE.findall(html))

    parsed: list[UPIPaymentURI] = []
    seen_uris: set[str] = set()
    for cand in candidates:
        upi = parse_upi_uri(cand)
        if upi is not None and upi.raw_uri not in seen_uris:
            seen_uris.add(upi.raw_uri)
            parsed.append(upi)

    return qr_payloads, parsed
