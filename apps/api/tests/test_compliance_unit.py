"""Unit compliance tests for API templates, Tamil PDF safety, and scoring contracts."""

from __future__ import annotations

from pathlib import Path

import pytest
from trace_api.documents import (
    NoticeValidationError,
    PdfRendererUnavailableError,
    convert_docx_to_pdf,
    ensure_default_templates,
    extract_docx_text,
    render_docx_from_template,
)


def test_no02_require_existing_templates_fails_when_missing(tmp_path: Path) -> None:
    """NO-02: fail closed when configured template directory lacks required DOCX templates."""
    with pytest.raises((FileNotFoundError, NoticeValidationError)):
        ensure_default_templates(tmp_path / "missing_templates", require_existing=True)


def test_no01_tamil_pdf_generation_preserves_non_ascii_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NO-01: Tamil draft DOCX carries DRAFT watermark; PDF fails closed without LibreOffice."""
    tpls = ensure_default_templates(tmp_path / "templates")
    ctx = {
        "notice_no": "TNCCW/2027/0099/v1",
        "date": "2027-01-01 10:00 UTC",
        "issuing_officer": "usr-sup-2",
        "unit": "cyber-chennai (chennai)",
        "addressee_name": "NIXI .IN Registry Abuse",
        "addressee_role": "ccTLD Registry (.in)",
        "url": "https://tamil-scam.example.in/pay",
        "final_url": "https://tamil-scam.example.in/pay",
        "domain": "tamil-scam.example.in",
        "handle": "https://tamil-scam.example.in/pay",
        "verified_category": "investment_trading_scam",
        "justification_template": "Section 79(3)(b) IT Act 2000",
        "justification_facts": "தமிழ்நாடு சைபர் குற்றப் பிரிவு — உறுதிசெய்யப்பட்ட மோசடி.",
        "complaint_refs": "NCRP-2027-9001",
        "capture_timestamps": "2027-01-01T09:00:00Z",
        "evidence_hashes": "deadbeef" * 8,
        "evidence_annex_ref": "ANNEX-0099",
        "legal_provision": "Section 79(3)(b) IT Act 2000",
        "compliance_deadline": "2027-01-02 10:00 UTC",
        "contact": "cybercell-notices@tnpolice.gov.in",
    }
    ta_docx = render_docx_from_template(tpls["sec79_ta"], ctx, is_draft=True, draft_language="ta")
    ta_text = extract_docx_text(ta_docx)
    assert "வரைவு" in ta_text
    assert "DRAFT" in ta_text

    # Without LibreOffice or explicit dev opt-in, convert_docx_to_pdf MUST fail closed.
    monkeypatch.delenv("TRACE_ALLOW_FALLBACK_PDF", raising=False)
    try:
        pdf_bytes, engine = convert_docx_to_pdf(ta_docx)
        assert engine == "libreoffice"
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 800
    except PdfRendererUnavailableError:
        # On a host without LibreOffice, verify opt-in dev fallback still works cleanly.
        monkeypatch.setenv("TRACE_ALLOW_FALLBACK_PDF", "1")
        pdf_bytes, engine = convert_docx_to_pdf(ta_docx)
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 800
        assert engine == "fallback_pdf"
