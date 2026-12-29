"""DOCX/PDF Notice & BSA 2023 Certificate generation, LibreOffice conversion & pyHanko hook."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from docxtpl import DocxTemplate

from trace_api.documents.templates import (
    REQUIRED_APPENDIX_B_FIELDS,
    REQUIRED_BSA_CERTIFICATE_FIELDS,
    extract_docx_text,
    find_unfilled_placeholders,
    inject_draft_watermark,
)


class NoticeValidationError(ValueError):
    """Raised when notice placeholders are empty or unfilled (NTC-8)."""


class PdfRendererUnavailableError(RuntimeError):
    """Raised when LibreOffice headless PDF rendering is unavailable or fails."""


@dataclass(frozen=True)
class AddresseeContact:
    name: str
    role: str
    email: str


def default_addressees_path() -> Path:
    configured = os.environ.get("TRACE_ADDRESSEES_PATH")
    if configured:
        return Path(configured)
    candidates = [
        Path("config/addressees.yaml"),
        Path(__file__).resolve().parents[5] / "config" / "addressees.yaml",
    ]
    for p in candidates:
        if p.exists():
            return p
    return candidates[-1]


def resolve_addressee(
    role_kind: str = "registrar",
    *,
    domain: str = "",
    handle: str = "",
    rdap_registrar: str = "",
    rdap_abuse_email: str = "",
    asn: str = "",
    config_path: str | Path | None = None,
) -> AddresseeContact:
    """Resolve abuse / grievance officer contact from RDAP, ASN, or config/addressees.yaml."""
    path = Path(config_path) if config_path else default_addressees_path()
    directory: dict[str, Any] = {}
    if path.exists():
        directory = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

    if role_kind == "registrar":
        regs = directory.get("registrars", {})
        low = rdap_registrar.lower()
        for key, val in regs.items():
            if key != "default" and key in low and isinstance(val, dict):
                return AddresseeContact(
                    name=str(val["name"]),
                    role=str(val["role"]),
                    email=rdap_abuse_email or str(val["email"]),
                )
        if domain.lower().endswith(".in") and isinstance(regs.get("nixi_in"), dict):
            nixi = regs["nixi_in"]
            return AddresseeContact(
                name=str(nixi["name"]),
                role=str(nixi["role"]),
                email=rdap_abuse_email or str(nixi["email"]),
            )
        default_reg = regs.get("default", {})
        return AddresseeContact(
            name=rdap_registrar or str(default_reg.get("name", "Domain Registrar Abuse Desk")),
            role=str(default_reg.get("role", "Domain Registrar")),
            email=rdap_abuse_email
            or str(default_reg.get("email", "abuse-registrar@example.invalid")),
        )

    if role_kind == "hosting":
        hosts = directory.get("hosting_asn", {})
        clean_asn = re.sub(r"\D", "", str(asn)) if asn else ""
        if clean_asn and isinstance(hosts.get(clean_asn), dict):
            h = hosts[clean_asn]
            return AddresseeContact(name=str(h["name"]), role=str(h["role"]), email=str(h["email"]))
        dh = hosts.get("default", {})
        return AddresseeContact(
            name=str(dh.get("name", "Hosting Provider Abuse Desk")),
            role=str(dh.get("role", "Hosting Intermediary")),
            email=str(dh.get("email", "abuse-hosting@example.invalid")),
        )

    interm = directory.get("intermediaries", {})
    low_key = f"{domain} {handle}".lower()
    alias_map = {
        "wa.me": "whatsapp",
        "t.me": "telegram",
        "youtu.be": "youtube",
        "fb.com": "facebook",
        "instagr.am": "instagram",
    }
    for alias, target in alias_map.items():
        if alias in low_key:
            low_key = f"{low_key} {target}"
    for key, val in interm.items():
        if key in low_key and isinstance(val, dict):
            return AddresseeContact(
                name=str(val["name"]), role=str(val["role"]), email=str(val["email"])
            )
    return AddresseeContact(
        name="Intermediary Grievance Officer",
        role="Intermediary",
        email="grievance@example.invalid",
    )


def render_docx_from_template(
    template_path: Path,
    context: dict[str, Any],
    *,
    required_fields: tuple[str, ...] = REQUIRED_APPENDIX_B_FIELDS,
    is_draft: bool = False,
    draft_language: str = "en",
) -> bytes:
    """Render DOCX via docxtpl and fail if any mandatory field is empty or unfilled (NTC-8)."""
    missing_or_empty = [f for f in required_fields if not str(context.get(f, "") or "").strip()]
    if missing_or_empty:
        raise NoticeValidationError(
            f"Mandatory template fields missing or empty: {', '.join(missing_or_empty)}"
        )

    tpl = DocxTemplate(str(template_path))
    tpl.render(context, autoescape=True)
    buf = io.BytesIO()
    tpl.save(buf)
    rendered_bytes = buf.getvalue()

    rendered_text = extract_docx_text(rendered_bytes)
    leftover = find_unfilled_placeholders(rendered_text)
    if leftover:
        raise NoticeValidationError(f"Unfilled placeholders remain in DOCX: {leftover}")

    if is_draft:
        rendered_bytes = inject_draft_watermark(rendered_bytes, language=draft_language)

    return rendered_bytes


_ALLOWED_LIBREOFFICE_PATHS: tuple[str, ...] = (
    "/usr/bin/soffice",
    "/usr/bin/libreoffice",
    "/usr/local/bin/soffice",
    "/usr/local/bin/libreoffice",
    r"C:\Program Files\LibreOffice\program\soffice.exe",
)


def convert_docx_to_pdf(docx_bytes: bytes) -> tuple[bytes, str]:
    """Convert DOCX to PDF via headless LibreOffice (`soffice`), returning bytes and engine."""
    configured = os.environ.get("TRACE_LIBREOFFICE_BIN")
    soffice: str | None = None
    if configured:
        resolved = str(Path(configured).resolve())
        for allowed in _ALLOWED_LIBREOFFICE_PATHS:
            if resolved == allowed and Path(allowed).is_file():
                soffice = allowed
                break
    if not soffice:
        soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if soffice:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            docx_file = tmp_path / "notice.docx"
            pdf_file = tmp_path / "notice.pdf"
            docx_file.write_bytes(docx_bytes)
            proc = subprocess.run(  # noqa: S603
                [
                    soffice,
                    "--headless",
                    "--norestore",
                    "--convert-to",
                    "pdf",
                    "--outdir",
                    str(tmp_path),
                    str(docx_file),
                ],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if proc.returncode == 0 and pdf_file.exists():
                return pdf_file.read_bytes(), "libreoffice"
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            if os.environ.get("TRACE_ALLOW_FALLBACK_PDF") != "1":
                raise PdfRendererUnavailableError(
                    f"LibreOffice PDF conversion failed (exit {proc.returncode}): {detail}"
                )

    if os.environ.get("TRACE_ALLOW_FALLBACK_PDF") == "1":
        # Opt-in dev/unit host fallback only; production & acceptance fail closed.
        text = extract_docx_text(docx_bytes)
        return _fallback_minimal_pdf(text), "fallback_pdf"

    raise PdfRendererUnavailableError(
        "LibreOffice headless PDF renderer (`soffice`/`libreoffice`) is unavailable."
    )


def _find_unicode_font() -> str | None:
    """Locate a local TTF/TTC font capable of rendering Tamil + Latin Unicode glyphs."""
    candidates = (
        "/usr/share/fonts/truetype/lohit-tamil/Lohit-Tamil.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansTamil-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        r"C:\Windows\Fonts\Nirmala.ttc",
        r"C:\Windows\Fonts\latha.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    )
    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def _fallback_minimal_pdf(text: str) -> bytes:
    """Create a valid PDF preserving Unicode (Tamil/English) when LibreOffice is absent."""
    raw_lines = [line for line in text.splitlines() if line.strip()][:60]
    has_non_ascii = any(ord(ch) > 127 for line in raw_lines for ch in line)
    if has_non_ascii:
        font_path = _find_unicode_font()
        if font_path:
            from PIL import Image, ImageDraw, ImageFont

            font = ImageFont.truetype(font_path, 22)
            pages: list[Image.Image] = []
            lines_per_page = 38
            for start in range(0, max(1, len(raw_lines)), lines_per_page):
                img = Image.new("RGB", (1240, 1754), "white")
                draw = ImageDraw.Draw(img)
                y = 60
                for ln in raw_lines[start : start + lines_per_page]:
                    draw.text((60, y), ln[:120], fill=(20, 24, 31), font=font)
                    y += 40
                pages.append(img)
            out_buf = io.BytesIO()
            pages[0].save(
                out_buf,
                format="PDF",
                resolution=150.0,
                save_all=len(pages) > 1,
                append_images=pages[1:],
            )
            return out_buf.getvalue()

    lines = [line.encode("ascii", errors="replace").decode("ascii") for line in raw_lines][:45]
    escaped = [ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") for ln in lines]
    stream_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for idx, ln in enumerate(escaped):
        if idx == 0:
            stream_cmds.append(f"({ln}) Tj")
        else:
            stream_cmds.append(f"T* ({ln}) Tj")
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("ascii")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
        ),
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def render_bsa_certificate_docx(
    template_path: Path,
    context: dict[str, Any],
    *,
    is_draft: bool = False,
    draft_language: str = "en",
) -> bytes:
    return render_docx_from_template(
        template_path,
        context,
        required_fields=REQUIRED_BSA_CERTIFICATE_FIELDS,
        is_draft=is_draft,
        draft_language=draft_language,
    )


def sha256_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
