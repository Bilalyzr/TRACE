"""Dynamic synthetic asset generators for Scam Range (QR, OCR PNG, favicon, downloads)."""

from __future__ import annotations

import io
import zipfile
from functools import lru_cache
from pathlib import Path

import segno
from PIL import Image, ImageDraw, ImageFont

TAMIL_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/lohit-tamil/Lohit-Tamil.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansTamil-Regular.ttf",
    "C:/Windows/Fonts/nirmala.ttf",
    "C:/Windows/Fonts/latha.ttf",
)

LATIN_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "C:/Windows/Fonts/arial.ttf",
)


def _load_font(
    candidates: tuple[str, ...], size: int
) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


@lru_cache(maxsize=8)
def generate_upi_qr_png(upi_uri: str) -> bytes:
    """Render a scannable PNG QR code for a synthetic UPI payment URI."""
    qr = segno.make(upi_uri, error="M")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=8, border=4)
    return buf.getvalue()


@lru_cache(maxsize=1)
def generate_bank_ocr_png() -> bytes:
    """Render a bank transfer instruction image in English & Tamil for OCR testing."""
    img = Image.new("RGB", (860, 420), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)

    title_font = _load_font(LATIN_FONT_CANDIDATES, 26)
    body_font = _load_font(LATIN_FONT_CANDIDATES, 21)
    tamil_font = _load_font(TAMIL_FONT_CANDIDATES, 21)

    draw.rectangle([20, 20, 840, 400], outline=(30, 64, 175), width=3)
    draw.text((40, 38), "IMPS / NEFT PRIORITY DEPOSIT DETAILS", fill=(15, 23, 42), font=title_font)
    draw.text((40, 82), "Bank account details", fill=(30, 64, 175), font=body_font)
    draw.text((430, 82), "வங்கி கணக்கு விவரம்", fill=(30, 64, 175), font=tamil_font)

    # Lohit Tamil is a script-specific font; render Latin identifiers with the Latin font.
    lines = [
        ("Account Holder: SURESH BABU M", "கணக்கு பெயர்"),
        ("Account Number: 30981234567890", "கணக்கு எண்"),
        ("IFSC Code: SBIN0001234", "குறியீடு"),
        ("Bank & Branch: SBI Anna Salai, Chennai (Personal Savings)", ""),
        ("Note: Transfer Rs. 4,999 within 15 mins to unlock payout.", ""),
    ]
    y = 135
    for text, tamil_label in lines:
        draw.text((40, y), text, fill=(30, 41, 59), font=body_font)
        if tamil_label:
            draw.text((505, y), tamil_label, fill=(30, 41, 59), font=tamil_font)
        y += 46

    draw.text((40, 368), "[TRACE SYNTHETIC OCR FIXTURE]", fill=(100, 116, 139), font=body_font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@lru_cache(maxsize=1)
def generate_cluster_favicon_png() -> bytes:
    """Deterministic favicon shared across linked fraud sites (14-cluster-a/b/c)."""
    img = Image.new("RGBA", (32, 32), (185, 28, 28, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([4, 4, 27, 27], outline=(250, 204, 21, 255), width=3)
    draw.line([8, 22, 16, 10, 24, 22], fill=(255, 255, 255, 255), width=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_eicar_test_bytes() -> bytes:
    """Return the standard benign EICAR AV test string for ClamAV pipeline validation."""
    part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}"
    part2 = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    return (part1 + part2).encode("ascii")


@lru_cache(maxsize=1)
def generate_dummy_apk_bytes() -> bytes:
    """Return a harmless synthetic ZIP archive mimicking an Android APK payload."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "AndroidManifest.xml",
            "<manifest package='invalid.trace.lab.kycupdate'><!-- synthetic dummy --></manifest>",
        )
        zf.writestr("META-INF/TRACE_LAB.txt", "TRACE synthetic harmless dummy APK fixture.\n")
    return buf.getvalue()
