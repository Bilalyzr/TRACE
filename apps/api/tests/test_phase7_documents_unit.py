"""Unit tests for Phase 7 DOCX/PDF notice generation, Appendix B validation & STIX/MISP builders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import stix2
from docx import Document as DocxDocument
from trace_api.documents import (
    REQUIRED_APPENDIX_B_FIELDS,
    REQUIRED_BSA_CERTIFICATE_FIELDS,
    NoticeValidationError,
    PdfRendererUnavailableError,
    convert_docx_to_pdf,
    ensure_default_templates,
    extract_docx_text,
    render_bsa_certificate_docx,
    render_docx_from_template,
    resolve_addressee,
    validate_template_has_fields,
)


def _sample_appendix_b_context() -> dict[str, Any]:
    return {
        "notice_no": "TNCCW/2026/0001/v1",
        "date": "2026-12-20 12:00 UTC",
        "issuing_officer": "usr-sup-approver",
        "unit": "cyber-chennai (chennai)",
        "addressee_name": "NIXI .IN Registry Abuse <abuse@registry.in>",
        "addressee_role": "ccTLD Registry (.in)",
        "url": "https://fake-trade.in/deposit",
        "final_url": "https://fake-trade.in/deposit",
        "domain": "fake-trade.in",
        "handle": "https://fake-trade.in/deposit",
        "verified_category": "investment_trading_scam",
        "justification_template": "Section 79(3)(b) IT Act 2000",
        "justification_facts": "Confirmed investment fraud soliciting personal UPI deposits.",
        "complaint_refs": "NCRP-2026-1001, NCRP-2026-1002",
        "capture_timestamps": "2026-12-20T11:30:00+00:00",
        "evidence_hashes": "abc123def456...",
        "evidence_annex_ref": "ANNEX-0001",
        "legal_provision": "Section 79(3)(b) IT Act 2000 & Rule 3(1)(b)(d) IT Rules 2021",
        "compliance_deadline": "2026-12-21 12:00 UTC",
        "contact": "cybercell-notices@tnpolice.gov.in",
    }


def test_default_templates_have_all_mandatory_placeholders(tmp_path: Path) -> None:
    tpls = ensure_default_templates(tmp_path / "templates")
    assert validate_template_has_fields(tpls["sec79_en"], REQUIRED_APPENDIX_B_FIELDS) == []
    assert validate_template_has_fields(tpls["sec79_ta"], REQUIRED_APPENDIX_B_FIELDS) == []
    assert validate_template_has_fields(tpls["bsa2023_en"], REQUIRED_BSA_CERTIFICATE_FIELDS) == []


def test_render_docx_fails_on_empty_mandatory_field(tmp_path: Path) -> None:
    tpls = ensure_default_templates(tmp_path / "templates")
    ctx = _sample_appendix_b_context()
    ctx["evidence_hashes"] = "   "
    with pytest.raises(NoticeValidationError, match="evidence_hashes"):
        render_docx_from_template(tpls["sec79_en"], ctx)


def test_render_english_tamil_and_bsa_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tpls = ensure_default_templates(tmp_path / "templates")
    ctx = _sample_appendix_b_context()

    en_bytes = render_docx_from_template(tpls["sec79_en"], ctx, is_draft=True, draft_language="en")
    en_text = extract_docx_text(en_bytes)
    assert "DRAFT" in en_text
    assert "TNCCW/2026/0001/v1" in en_text
    assert "investment_trading_scam" in en_text

    ta_bytes = render_docx_from_template(tpls["sec79_ta"], ctx, is_draft=True, draft_language="ta")
    ta_text = extract_docx_text(ta_bytes)
    assert "தமிழ்நாடு காவல்துறை" in ta_text
    assert "வரைவு" in ta_text
    assert "DRAFT" in ta_text
    assert "TNCCW/2026/0001/v1" in ta_text

    monkeypatch.delenv("TRACE_ALLOW_FALLBACK_PDF", raising=False)
    try:
        pdf_bytes, engine = convert_docx_to_pdf(en_bytes)
        assert engine == "libreoffice"
        assert pdf_bytes.startswith(b"%PDF")
    except PdfRendererUnavailableError:
        monkeypatch.setenv("TRACE_ALLOW_FALLBACK_PDF", "1")
        pdf_bytes, engine = convert_docx_to_pdf(en_bytes)
        assert engine == "fallback_pdf"
        assert pdf_bytes.startswith(b"%PDF")

    bsa_ctx = {
        "certificate_no": "BSA63/2026/0001",
        "date": "2026-12-20 12:00 UTC",
        "issuing_officer": "usr-sup-approver",
        "unit": "cyber-chennai",
        "url": "https://fake-trade.in/deposit",
        "final_url": "https://fake-trade.in/deposit",
        "domain": "fake-trade.in",
        "capture_timestamps": "2026-12-20T11:30:00+00:00",
        "evidence_hashes": "deadbeef" * 8,
        "storage_reference": "WORM://0001",
        "verifier_id": "usr-sup-verifier",
    }
    bsa_bytes = render_bsa_certificate_docx(tpls["bsa2023_en"], bsa_ctx)
    assert "SECTION 63 OF BHARATIYA SAKSHYA ADHINIYAM, 2023" in extract_docx_text(bsa_bytes)


def test_validate_incomplete_custom_docx_detects_missing_fields(tmp_path: Path) -> None:
    bad_docx = tmp_path / "broken.docx"
    doc = DocxDocument()
    doc.add_paragraph("Notice No: {{ notice_no }}")
    doc.save(str(bad_docx))
    missing = validate_template_has_fields(bad_docx, REQUIRED_APPENDIX_B_FIELDS)
    assert "evidence_hashes" in missing
    assert "notice_no" not in missing


def test_addressee_directory_resolution() -> None:
    nixi = resolve_addressee("registrar", domain="scam-site.in")
    assert "NIXI" in nixi.name or ".in" in nixi.role.lower()

    wa = resolve_addressee("intermediary", domain="wa.me")
    assert "WhatsApp" in wa.name or "Meta" in wa.name


def test_stix2_bundle_parses_cleanly() -> None:
    ind = stix2.Indicator(
        name="TRACE Verified: https://fake-trade.in",
        pattern="[url:value = 'https://fake-trade.in']",
        pattern_type="stix",
        labels=["malicious-activity", "investment_trading_scam"],
    )
    bundle = stix2.Bundle(objects=[ind], allow_custom=True)
    parsed = stix2.parse(json.loads(bundle.serialize()), allow_custom=True)
    assert parsed.type == "bundle"
    assert len(parsed.objects) == 1
