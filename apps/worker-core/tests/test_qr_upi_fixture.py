"""PA-01: a synthetic, non-routable UPI QR decodes through the payment pipeline.

Uses a reserved fixture VPA that resolves to nothing — no real payment target is
contacted and no payment is ever initiated (B(g) / D safety conditions).
"""

from __future__ import annotations

import io
import logging

import numpy as np
import pytest
from PIL import Image
from trace_worker_core.payment.qr import extract_upi_qrs, parse_upi_uri

logger = logging.getLogger(__name__)

# Reserved, non-routable synthetic UPI target — intentionally not a real VPA.
SYN_UPI = "upi://pay?pa=syntheticscam@fixturebank&pn=Fixture%20Payee&am=4999.00&cu=INR&tn=Job%20fee"


def _render_qr_png(text: str) -> bytes | None:
    """Render a QR PNG using whatever encoder is available (zxing-cpp, then segno)."""
    # Preferred: zxing-cpp (a declared worker-core dependency). Handle both the
    # newer create_barcode/write_barcode_to_image API and the deprecated writer.
    try:
        import zxingcpp

        img = None
        if hasattr(zxingcpp, "create_barcode"):
            barcode = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
            img = zxingcpp.write_barcode_to_image(barcode)
        elif hasattr(zxingcpp, "write_barcode"):
            img = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, text)
        if img is not None:
            pil = (
                img.convert("L")
                if isinstance(img, Image.Image)
                else Image.fromarray(np.array(img)).convert("L")
            )
            pil = pil.resize((320, 320), Image.Resampling.NEAREST)
            buf = io.BytesIO()
            pil.save(buf, format="PNG")
            return buf.getvalue()
    except Exception as exc:
        logger.debug("zxingcpp QR encoding fallback: %s", exc)
    # Fallback: segno (pure-python QR encoder).
    try:
        import segno

        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="png", scale=6)
        return buf.getvalue()
    except Exception as exc:
        logger.debug("segno QR encoding unavailable: %s", exc)
        return None


def test_parse_upi_uri_extracts_payee_and_amount() -> None:
    """The upi://pay parser pulls the payee VPA and amount without any image."""
    upi = parse_upi_uri(SYN_UPI)
    assert upi is not None
    assert upi.pa == "syntheticscam@fixturebank"
    assert upi.pn == "Fixture Payee"
    assert upi.am == "4999.00"
    assert upi.cu == "INR"


def test_synthetic_upi_qr_decodes_through_pipeline() -> None:
    """A rendered synthetic QR decodes and parses into the expected UPI fields."""
    png = _render_qr_png(SYN_UPI)
    if png is None:
        pytest.skip("No QR encoder (zxing-cpp/segno) available in this environment")
    payloads, parsed = extract_upi_qrs([png])
    assert any(p.startswith("upi://pay") for p in payloads)
    assert len(parsed) == 1
    assert parsed[0].pa == "syntheticscam@fixturebank"
    assert parsed[0].am == "4999.00"
