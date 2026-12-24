"""Multilingual OCR (PaddleOCR primary with Tamil+English Tesseract fallback) (PAY-3)."""

from __future__ import annotations

import contextlib
import io
import re
from dataclasses import dataclass

import cv2
import numpy as np
import pytesseract
from PIL import Image
from trace_extract.validators import canonicalize_ifsc

from trace_domain import IndicatorType
from trace_extract import extract_indicators

_HOLDER_LINE_RE = re.compile(
    r"(?:account\s*holder(?:\s*/\s*[^A-Z\n:]{0,24})?|beneficiary|payee|a/c\s*name|கணக்கு\s*பெயர்)"
    r"\s*[:\-]?\s*([A-Za-z][A-Za-z. ]{2,50})",
    re.IGNORECASE,
)
_IFSC_OCR_RE = re.compile(r"\b([A-Za-z]{4}0[A-Za-z0-9]{6})\b")
_ACCT_OCR_RE = re.compile(
    r"(?:account\s*number|a/c\s*no|acct|கணக்கு\s*எண்)[^\d\n]{0,30}([\d][\d ]{7,20}\d)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OCRPaymentExtraction:
    """Extracted OCR text and structured payment entities from images/screenshots."""

    backends_used: tuple[str, ...]
    raw_text: str
    vpas: tuple[str, ...]
    bank_accounts: tuple[str, ...]
    ifscs: tuple[str, ...]
    account_holders: tuple[str, ...]


def _preprocess_for_ocr(pil_img: Image.Image) -> np.ndarray[tuple[int, ...], np.dtype[np.uint8]]:
    rgb = np.asarray(pil_img.convert("RGB"))
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    h, w = gray.shape[:2]
    if max(h, w) < 1600:
        gray = cv2.resize(gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)
    denoised = cv2.GaussianBlur(gray, (3, 3), 0)
    return denoised.astype(np.uint8)


def _try_paddle_ocr(img_arr: np.ndarray[tuple[int, ...], np.dtype[np.uint8]]) -> str | None:
    try:
        from paddleocr import PaddleOCR
    except ImportError:
        return None
    with contextlib.suppress(Exception):
        ocr = PaddleOCR(use_angle_cls=True, lang="en", show_log=False)
        res = ocr.ocr(img_arr, cls=True)
        lines: list[str] = []
        for page_res in res or []:
            for det in page_res or []:
                if isinstance(det, (list, tuple)) and len(det) >= 2:
                    txt = det[1][0] if isinstance(det[1], (list, tuple)) else ""
                    if txt:
                        lines.append(str(txt))
        joined = "\n".join(lines).strip()
        if joined:
            return joined
    return None


def _try_tesseract_ocr(img_arr: np.ndarray[tuple[int, ...], np.dtype[np.uint8]]) -> str | None:
    for lang in ("eng+tam", "eng"):
        with contextlib.suppress(Exception):
            text = pytesseract.image_to_string(
                Image.fromarray(img_arr),
                lang=lang,
                config="--psm 6",
            )
            if isinstance(text, str) and text.strip():
                # Mixed-script recognition can mistake Latin bank codes for digits.
                # Recover only well-formed IFSC candidates from an English OCR pass.
                if (
                    lang == "eng+tam"
                    and "ifsc" in text.casefold()
                    and not _IFSC_OCR_RE.search(text)
                ):
                    with contextlib.suppress(Exception):
                        english = pytesseract.image_to_string(
                            Image.fromarray(img_arr), lang="eng", config="--psm 6"
                        )
                        candidates = _IFSC_OCR_RE.findall(english)
                        if candidates:
                            text += "\n" + "\n".join(candidates)
                return text.strip()
    return None


def ocr_image_bytes(raw: bytes) -> tuple[str, str]:
    """Run PaddleOCR (preferred) with Tesseract (Tamil+English) fallback on one image."""
    try:
        pil_img = Image.open(io.BytesIO(raw))
    except Exception:
        return "none", ""

    proc = _preprocess_for_ocr(pil_img)
    paddle_txt = _try_paddle_ocr(proc)
    if paddle_txt:
        return "paddleocr", paddle_txt

    tess_txt = _try_tesseract_ocr(proc)
    if tess_txt:
        return "tesseract", tess_txt

    return "none", ""


def analyze_payment_images_ocr(images: list[bytes]) -> OCRPaymentExtraction:
    """Run OCR over payment images/screenshots to recover accounts, IFSCs, and VPAs (PAY-3)."""
    backends: list[str] = []
    texts: list[str] = []

    for img in images:
        if not img:
            continue
        backend, text = ocr_image_bytes(img)
        if backend != "none":
            backends.append(backend)
        if text:
            texts.append(text)

    combined = "\n".join(texts).strip()
    if not combined:
        return OCRPaymentExtraction(
            backends_used=tuple(dict.fromkeys(backends)),
            raw_text="",
            vpas=(),
            bank_accounts=(),
            ifscs=(),
            account_holders=(),
        )

    ext = extract_indicators(combined)
    vpas = [i.canonical_value for i in ext.indicators if i.indicator_type == IndicatorType.UPI_VPA]
    accts = [
        i.canonical_value for i in ext.indicators if i.indicator_type == IndicatorType.BANK_ACCOUNT
    ]
    ifscs = [i.canonical_value for i in ext.indicators if i.indicator_type == IndicatorType.IFSC]

    # Supplement regexes in case OCR rendered localized Tamil labels around numbers/IFSCs
    for match in _IFSC_OCR_RE.findall(combined):
        code = canonicalize_ifsc(match)
        if code and code not in ifscs:
            ifscs.append(code)
    for match in _ACCT_OCR_RE.findall(combined):
        digits = re.sub(r"\s+", "", match)
        if 9 <= len(digits) <= 18 and digits not in accts:
            accts.append(digits)

    holders: list[str] = []
    for h in _HOLDER_LINE_RE.findall(combined):
        cleaned = re.sub(r"\s+", " ", h).strip(" .:-")
        # Strip trailing/mixed parenthesized non-Latin artifacts while preserving names
        cleaned = re.sub(r"^[^\w]+", "", cleaned).strip()
        if cleaned and cleaned not in holders:
            holders.append(cleaned)

    return OCRPaymentExtraction(
        backends_used=tuple(dict.fromkeys(backends)),
        raw_text=combined,
        vpas=tuple(dict.fromkeys(vpas)),
        bank_accounts=tuple(dict.fromkeys(accts)),
        ifscs=tuple(dict.fromkeys(ifscs)),
        account_holders=tuple(holders),
    )
