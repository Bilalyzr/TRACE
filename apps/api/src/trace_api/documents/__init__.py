"""Notice & BSA 2023 Electronic-Evidence Certificate document generation package."""

from trace_api.documents.service import (
    AddresseeContact,
    NoticeValidationError,
    PdfRendererUnavailableError,
    convert_docx_to_pdf,
    render_bsa_certificate_docx,
    render_docx_from_template,
    resolve_addressee,
    sha256_digest,
)
from trace_api.documents.templates import (
    REQUIRED_APPENDIX_B_FIELDS,
    REQUIRED_BSA_CERTIFICATE_FIELDS,
    ensure_default_templates,
    extract_docx_text,
    find_unfilled_placeholders,
    inject_draft_watermark,
    validate_template_has_fields,
)

__all__ = [
    "REQUIRED_APPENDIX_B_FIELDS",
    "REQUIRED_BSA_CERTIFICATE_FIELDS",
    "AddresseeContact",
    "NoticeValidationError",
    "PdfRendererUnavailableError",
    "convert_docx_to_pdf",
    "ensure_default_templates",
    "extract_docx_text",
    "find_unfilled_placeholders",
    "inject_draft_watermark",
    "render_bsa_certificate_docx",
    "render_docx_from_template",
    "resolve_addressee",
    "sha256_digest",
    "validate_template_has_fields",
]
