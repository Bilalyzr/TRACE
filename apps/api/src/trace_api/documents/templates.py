"""DOCX template builders & Appendix B placeholder validators (NTC-1, NTC-4, NTC-5, NTC-8)."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

# All 20 mandatory placeholders from PRD Appendix B
REQUIRED_APPENDIX_B_FIELDS: tuple[str, ...] = (
    "notice_no",
    "date",
    "issuing_officer",
    "unit",
    "addressee_name",
    "addressee_role",
    "url",
    "final_url",
    "domain",
    "handle",
    "verified_category",
    "justification_template",
    "justification_facts",
    "complaint_refs",
    "capture_timestamps",
    "evidence_hashes",
    "evidence_annex_ref",
    "legal_provision",
    "compliance_deadline",
    "contact",
)

REQUIRED_BSA_CERTIFICATE_FIELDS: tuple[str, ...] = (
    "certificate_no",
    "date",
    "issuing_officer",
    "unit",
    "url",
    "final_url",
    "domain",
    "capture_timestamps",
    "evidence_hashes",
    "storage_reference",
    "verifier_id",
)

_UNFILLED_PLACEHOLDER_RE = re.compile(r"\{\{?\s*[a-zA-Z0-9_]+\s*\}?\}")


def extract_docx_text(docx_source: Path | bytes) -> str:
    """Extract all paragraph and table cell text from a DOCX file or bytes."""
    doc = (
        DocxDocument(io.BytesIO(docx_source))
        if isinstance(docx_source, (bytes, bytearray))
        else DocxDocument(str(docx_source))
    )
    chunks: list[str] = [p.text for p in doc.paragraphs if p.text]
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                if cell.text:
                    chunks.append(cell.text)
    return "\n".join(chunks)


def validate_template_has_fields(
    docx_source: Path | bytes,
    required_fields: tuple[str, ...] = REQUIRED_APPENDIX_B_FIELDS,
) -> list[str]:
    """Return list of missing required placeholders in a DOCX template (NTC-8)."""
    txt = extract_docx_text(docx_source)
    missing: list[str] = []
    for field in required_fields:
        tokens = (f"{{{{ {field} }}}}", f"{{{{{field}}}}}", f"{{{field}}}")
        if not any(tok in txt for tok in tokens):
            missing.append(field)
    return missing


def find_unfilled_placeholders(text: str) -> list[str]:
    """Detect any remaining unfilled `{field}` or `{{ field }}` tokens after render (NTC-8)."""
    return sorted(set(_UNFILLED_PLACEHOLDER_RE.findall(text)))


DRAFT_BANNER_EN = "STATUS: DRAFT — NOT FOR EXTERNAL TRANSMISSION (HUMAN APPROVAL REQUIRED)"
DRAFT_BANNER_TA = "நிலை: வரைவு (DRAFT) — வெளிப்புற அனுப்புகைக்கு அல்ல (மனித ஒப்புதல் தேவை)"


def _set_bilingual_rfonts(
    rpr_parent: Any, *, ascii_font: str = "Noto Sans", cs_font: str = "Noto Sans Tamil"
) -> None:
    """Bind Latin (ascii/hAnsi) and Tamil Complex Script (cs) fonts explicitly in OOXML."""
    rpr = rpr_parent.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rfonts.set(qn("w:ascii"), ascii_font)
    rfonts.set(qn("w:hAnsi"), ascii_font)
    rfonts.set(qn("w:eastAsia"), ascii_font)
    rfonts.set(qn("w:cs"), cs_font)


def _normalize_docx_bilingual_fonts(doc: Any) -> None:
    """Ensure every style and run separates Noto Sans (Latin) from Noto Sans Tamil (CS)."""
    for style_name in ("Normal", "Heading 1", "Heading 2"):
        if style_name in doc.styles:
            _set_bilingual_rfonts(doc.styles[style_name]._element)
    for p in doc.paragraphs:
        for run in p.runs:
            _set_bilingual_rfonts(run._r)
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    for run in p.runs:
                        _set_bilingual_rfonts(run._r)
    for section in doc.sections:
        for p in section.header.paragraphs:
            for run in p.runs:
                _set_bilingual_rfonts(run._r)


def inject_draft_watermark(docx_bytes: bytes, *, language: str = "en") -> bytes:
    """Inject a visible DRAFT banner in the body top and page header of rendered DOCX bytes."""
    doc = DocxDocument(io.BytesIO(docx_bytes))
    is_ta = language.lower() == "ta"
    banner_text = DRAFT_BANNER_TA if is_ta else DRAFT_BANNER_EN
    banner_color = RGBColor(0x9F, 0x12, 0x39)

    if doc.paragraphs:
        banner_p = doc.paragraphs[0].insert_paragraph_before("")
    else:
        banner_p = doc.add_paragraph("")
    banner_run = banner_p.add_run(banner_text)
    banner_run.bold = True
    banner_run.font.size = Pt(10)
    banner_run.font.color.rgb = banner_color
    _set_bilingual_rfonts(banner_run._r)

    for section in doc.sections:
        hdr = section.header
        hp = hdr.paragraphs[0] if hdr.paragraphs else hdr.add_paragraph("")
        hp.text = ""
        hrun = hp.add_run(banner_text)
        hrun.bold = True
        hrun.font.size = Pt(9)
        hrun.font.color.rgb = banner_color
        _set_bilingual_rfonts(hrun._r)

    # Also enforce proper Latin vs Tamil Complex Script font bindings across custom templates.
    _normalize_docx_bilingual_fonts(doc)

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def _apply_font(doc: Any, font_name: str) -> None:
    for style_name in ("Normal", "Heading 1", "Heading 2"):
        if style_name in doc.styles:
            style = doc.styles[style_name]
            style.font.name = font_name
            _set_bilingual_rfonts(
                style._element,
                ascii_font="Noto Sans",
                cs_font="Noto Sans Tamil",
            )
            if style_name == "Normal":
                style.font.size = Pt(11)


def build_sec79_english_template(out_path: Path) -> Path:
    doc = DocxDocument()
    _apply_font(doc, "Noto Sans")
    doc.add_heading("TAMIL NADU POLICE — CYBER CRIME WING", level=1)
    doc.add_heading(
        "NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000", level=2
    )

    lines = [
        "Notice No: {{ notice_no }}    Date: {{ date }}",
        "Issuing Officer: {{ issuing_officer }} ({{ unit }})",
        "To: {{ addressee_name }} ({{ addressee_role }})",
        "Subject: Unlawful / Fraudulent Digital Infrastructure Takedown Direction",
        "",
        "1. Target URL: {{ url }}",
        "2. Final Resolved URL: {{ final_url }}",
        "3. Domain: {{ domain }} | Handle/Identifier: {{ handle }}",
        "4. Verified Fraud Category: {{ verified_category }}",
        "5. Linked Complaint Reference(s): {{ complaint_refs }}",
        "",
        "Legal Basis:",
        "{{ legal_provision }}",
        "",
        "Basis & Verified Facts:",
        "{{ justification_template }}",
        "{{ justification_facts }}",
        "",
        "Forensic Capture & Evidence Annex:",
        "Capture Timestamps (UTC / IST): {{ capture_timestamps }}",
        "SHA-256 Evidence Hashes: {{ evidence_hashes }}",
        "Evidence Annex Ref: {{ evidence_annex_ref }}",
        "",
        "Compliance Deadline: {{ compliance_deadline }}",
        "Official Contact for Compliance Confirmation: {{ contact }}",
    ]
    for line in lines:
        doc.add_paragraph(line)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return out_path


def build_sec79_tamil_template(out_path: Path) -> Path:
    doc = DocxDocument()
    _apply_font(doc, "Noto Sans Tamil")
    doc.add_heading("தமிழ்நாடு காவல்துறை — சைபர் குற்றப் பிரிவு", level=1)
    doc.add_heading("தகவல் தொழில்நுட்பச் சட்டம், 2000 — பிரிவு 79(3)(b) கீழ் நீக்கல் அறிவிப்பு", level=2)

    lines = [
        "அறிவிப்பு எண்: {{ notice_no }}    தேதி: {{ date }}",
        "வழங்கும் அதிகாரி: {{ issuing_officer }} ({{ unit }})",
        "பெறுநர்: {{ addressee_name }} ({{ addressee_role }})",
        "பொருள்: மோசடி இணையதளம் / கணக்கை முடக்க உத்தரவு",
        "",
        "1. இலக்கு இணைய முகவரி (URL): {{ url }}",
        "2. இறுதி முகவரி (Final URL): {{ final_url }}",
        "3. டொமைன்: {{ domain }} | அடையாளம்: {{ handle }}",
        "4. உறுதிசெய்யப்பட்ட மோசடி வகை: {{ verified_category }}",
        "5. தொடர்புடைய புகார் எண்கள்: {{ complaint_refs }}",
        "",
        "சட்டப் பிரிவு:",
        "{{ legal_provision }}",
        "",
        "உறுதிசெய்யப்பட்ட ஆதார விவரங்கள்:",
        "{{ justification_template }}",
        "{{ justification_facts }}",
        "",
        "டிஜிட்டல் ஆதாரப் பட்டியல் (Evidence Annex):",
        "பதிவு நேரங்கள் (UTC / IST): {{ capture_timestamps }}",
        "SHA-256 ஹாஷ் மதிப்புகள்: {{ evidence_hashes }}",
        "இணைப்பு எண்: {{ evidence_annex_ref }}",
        "",
        "நிறைவேற்ற வேண்டிய காலக்கெடு: {{ compliance_deadline }}",
        "தொடர்பு முகவரி: {{ contact }}",
    ]
    for line in lines:
        p = doc.add_paragraph(line)
        for run in p.runs:
            _set_bilingual_rfonts(run._r, ascii_font="Noto Sans", cs_font="Noto Sans Tamil")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return out_path


def build_bsa2023_certificate_template(out_path: Path) -> Path:
    doc = DocxDocument()
    _apply_font(doc, "Noto Sans")
    doc.add_heading("CERTIFICATE UNDER SECTION 63 OF BHARATIYA SAKSHYA ADHINIYAM, 2023", level=1)

    lines = [
        "Certificate No: {{ certificate_no }}    Date: {{ date }}",
        "Certifying Officer: {{ issuing_officer }} ({{ unit }})",
        "Verified Reviewer: {{ verifier_id }}",
        "Subject URL: {{ url }} | Final URL: {{ final_url }} | Domain: {{ domain }}",
        "Capture Timestamps (NTP UTC / IST): {{ capture_timestamps }}",
        "WORM Evidence Storage Reference: {{ storage_reference }}",
        "Cryptographic SHA-256 Hashes: {{ evidence_hashes }}",
        "",
        "I hereby certify that the electronic records described above were captured in an "
        "isolated read-only Collection Enclave, hashed immediately using SHA-256, signed with "
        "Ed25519, and stored without modification in WORM storage.",
    ]
    for line in lines:
        doc.add_paragraph(line)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return out_path


def default_templates_dir() -> Path:
    candidates = [
        Path("config/templates"),
        Path(__file__).resolve().parents[5] / "config" / "templates",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[-1]


def ensure_default_templates(
    templates_dir: Path | None = None, *, require_existing: bool = False
) -> dict[str, Path]:
    """Ensure English/Tamil Sec 79(3)(b) & BSA 2023 DOCX templates exist on disk."""
    base = templates_dir or default_templates_dir()
    en_path = base / "sec79_notice_en.docx"
    ta_path = base / "sec79_notice_ta.docx"
    bsa_path = base / "bsa2023_certificate_en.docx"

    if require_existing:
        missing = [
            name
            for name, p in (
                ("sec79_en", en_path),
                ("sec79_ta", ta_path),
                ("bsa2023_en", bsa_path),
            )
            if not p.exists()
        ]
        if missing:
            raise FileNotFoundError(f"Missing required notice template(s): {', '.join(missing)}")
        return {"sec79_en": en_path, "sec79_ta": ta_path, "bsa2023_en": bsa_path}

    base.mkdir(parents=True, exist_ok=True)
    if not en_path.exists():
        build_sec79_english_template(en_path)
    if not ta_path.exists():
        build_sec79_tamil_template(ta_path)
    if not bsa_path.exists():
        build_bsa2023_certificate_template(bsa_path)

    return {"sec79_en": en_path, "sec79_ta": ta_path, "bsa2023_en": bsa_path}
