"""High-throughput NCRP/CCW batch ingestion parser, validator, and extractor (ING-1..ING-9)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from trace_evidence import StoredEvidence, WORMStore
from trace_extract import ExtractedIndicator, extract_indicators
from trace_worker_core.profiles import (
    ProfileMatch,
    load_mapping_profiles,
    match_mapping_profile,
    read_tabular_sheets,
)

MAX_INGEST_BYTES = 200 * 1024 * 1024  # 200 MB (ING-1)


@lru_cache(maxsize=1)
def _load_reference_whitelist() -> tuple[frozenset[str], frozenset[str]]:
    candidates = [
        Path("config/whitelists/trusted_domains.yaml"),
        Path(__file__).resolve().parents[4] / "config" / "whitelists" / "trusted_domains.yaml",
    ]
    for path in candidates:
        if path.exists():
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            suffixes = frozenset(str(s).strip().lower() for s in raw.get("suffix_allowlist", []))
            domains = frozenset(str(d).strip().lower() for d in raw.get("trusted_domains", []))
            return suffixes, domains
    return frozenset({"gov.in", "nic.in"}), frozenset({"cybercrime.gov.in", "sbi.co.in"})


def _is_trusted_reference(canonical_value: str) -> bool:
    suffixes, domains = _load_reference_whitelist()
    raw = canonical_value.strip().lower()
    host = (urlsplit(raw).hostname or raw) if "://" in raw else raw.split("/")[0].split(":")[0]
    host = host.strip(".")
    if not host:
        return False
    if host in domains or any(host.endswith(f".{d}") for d in domains):
        return True
    return any(host == suf or host.endswith(f".{suf}") for suf in suffixes)


@dataclass(frozen=True)
class ReviewMentionCandidate:
    """Preserved non-suspect mention (victim/platform_reference/unattributed) with exact spans."""

    indicator_type: str
    raw_value: str
    canonical_value: str
    mention_role: str  # victim | platform_reference | unknown
    is_victim_pii: bool
    span_start: int | None
    span_end: int | None
    context_snippet: str


@dataclass(frozen=True)
class RowRejection:
    """Explicit row-level validation failure (ING-5)."""

    sheet: str
    row_number: int
    complaint_id: str
    reason: str


@dataclass(frozen=True)
class ParsedComplaintRow:
    """Validated complaint row ready for Core Zone bulk persistence."""

    ncrp_id: str
    content_sha256: str
    file_sha256: str
    source_sheet: str
    source_row_number: int
    narrative: str
    suspect_details: str
    language: str
    category: str
    district: str
    unit: str
    loss_amount: float | None
    reported_at: datetime
    victim_pii_payload: str | None
    extracted_indicators: tuple[ExtractedIndicator, ...]
    review_mentions: tuple[ReviewMentionCandidate, ...] = ()


@dataclass(frozen=True)
class PreparedBatch:
    """Outcome of parsing, schema matching, validation, and deterministic extraction."""

    filename: str
    stored_evidence: StoredEvidence
    profile_match: ProfileMatch
    total_rows: int
    valid_rows: tuple[ParsedComplaintRow, ...]
    rejections: tuple[RowRejection, ...]
    requires_schema_confirmation: bool


def _parse_reported_at(raw: str) -> datetime:
    val = raw.strip()
    if not val:
        return datetime.now(UTC)
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(val, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(val)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return datetime.now(UTC)


def _parse_amount(raw: str) -> float | None:
    cleaned = raw.replace(",", "").replace("₹", "").replace("Rs.", "").replace("Rs", "").strip()
    if not cleaned:
        return None
    try:
        val = float(cleaned)
        return val if val >= 0 else None
    except ValueError:
        return None


def prepare_ingest_batch(
    raw_bytes: bytes,
    *,
    filename: str,
    default_unit: str = "hq",
    default_district: str = "statewide",
    forced_profile_id: str | None = None,
    schema_confirmed: bool = False,
    known_fingerprints: set[str] | None = None,
    worm_store: WORMStore | None = None,
) -> PreparedBatch:
    """Hash raw file immutably, match schema, validate rows, and extract indicators."""
    if len(raw_bytes) > MAX_INGEST_BYTES:
        raise ValueError(f"File '{filename}' exceeds 200 MB limit ({len(raw_bytes)} bytes)")
    if not raw_bytes:
        raise ValueError(f"File '{filename}' is empty")

    # ING-2: Hash raw file BEFORE parsing and store immutably in WORM evidence store
    store = worm_store or WORMStore()
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "bin"
    stored = store.write_bytes(raw_bytes, namespace="ingest_raw", ext=ext)

    sheets = read_tabular_sheets(raw_bytes, filename)
    if not sheets:
        raise ValueError(f"File '{filename}' contains no readable tabular sheets")

    profiles = load_mapping_profiles()
    primary_headers = sheets[0].dataframe.columns
    profile_match = match_mapping_profile(
        primary_headers, profiles, forced_profile_id=forced_profile_id
    )

    is_known_schema = schema_confirmed or (
        known_fingerprints is not None and profile_match.schema_fingerprint in known_fingerprints
    )
    if profile_match.missing_required or not is_known_schema:
        total = sum(sf.dataframe.height for sf in sheets)
        return PreparedBatch(
            filename=filename,
            stored_evidence=stored,
            profile_match=profile_match,
            total_rows=total,
            valid_rows=(),
            rejections=(),
            requires_schema_confirmation=True,
        )

    col_map = profile_match.column_map
    valid_rows: list[ParsedComplaintRow] = []
    rejections: list[RowRejection] = []
    total_rows = 0

    for sheet_frame in sheets:
        df = sheet_frame.dataframe
        sheet_name = sheet_frame.sheet_name
        rows_iter = df.iter_rows(named=True)
        for row_idx, row in enumerate(rows_iter, start=2):  # 1-indexed Excel row; header is row 1
            total_rows += 1
            ncrp_id = str(row.get(col_map["complaint_id"], "") or "").strip()
            narrative = str(row.get(col_map["narrative"], "") or "").strip()
            suspect_details = str(row.get(col_map["suspect_details"], "") or "").strip()

            missing_vals: list[str] = []
            if not ncrp_id:
                missing_vals.append("complaint_id")
            if not narrative:
                missing_vals.append("narrative")
            narrative_extract = (
                extract_indicators(narrative, include_tanglish=False) if narrative else None
            )
            if not suspect_details and not (narrative_extract and narrative_extract.indicators):
                missing_vals.append("suspect_details")
            if missing_vals:
                rejections.append(
                    RowRejection(
                        sheet=sheet_name,
                        row_number=row_idx,
                        complaint_id=ncrp_id,
                        reason=f"Missing required field(s): {', '.join(missing_vals)}",
                    )
                )
                continue

            category = (
                str(row.get(col_map["category"], "") or "").strip()
                if "category" in col_map
                else "other_cyber_fraud"
            ) or "other_cyber_fraud"
            district = (
                str(row.get(col_map["district"], "") or "").strip()
                if "district" in col_map
                else default_district
            ) or default_district
            unit = (
                str(row.get(col_map["unit"], "") or "").strip()
                if "unit" in col_map
                else default_unit
            ) or default_unit
            loss_amount = (
                _parse_amount(str(row.get(col_map["loss_amount"], "") or ""))
                if "loss_amount" in col_map
                else None
            )
            reported_at = (
                _parse_reported_at(str(row.get(col_map["reported_at"], "") or ""))
                if "reported_at" in col_map
                else datetime.now(UTC)
            )

            # Separate victim PII fields (encrypted Core Zone only, NEVER fed to extraction).
            victim_pii: dict[str, str] = {}
            for pii_field in (
                "victim_name",
                "victim_phone",
                "victim_email",
                "victim_account",
                "victim_vpa",
                "victim_upi",
                "complainant_account",
                "complainant_vpa",
            ):
                if pii_field in col_map:
                    val = str(row.get(col_map[pii_field], "") or "").strip()
                    if val:
                        victim_pii[pii_field] = val
            victim_pii_payload = json.dumps(victim_pii, sort_keys=True) if victim_pii else None

            canonical_content = f"{ncrp_id}|{narrative}|{suspect_details}"
            content_sha256 = hashlib.sha256(canonical_content.encode("utf-8")).hexdigest()

            extraction = extract_indicators(
                f"{narrative}\n{suspect_details}", include_tanglish=False
            )
            candidates = extract_indicators(suspect_details, include_tanglish=False)
            known = {
                i.canonical_value
                for value in victim_pii.values()
                for i in extract_indicators(value, include_tanglish=False).indicators
            }
            suspect = {i.canonical_value for i in candidates.indicators}

            # Only non-personal infrastructure indicators are auto-promoted when
            # suspect_details is blank; payment/personal identifiers stay in
            # review_mentions (never silently dropped, never leaked as suspect
            # into the indicator registry or enclave).
            _INFRA_NO_SUSPECT_COL_TYPES = frozenset(
                {
                    "url",
                    "domain",
                    "ip",
                    "app_package",
                }
            )
            has_suspect_col = bool(suspect_details.strip())
            redacted = extraction.normalized_text
            victim_only: set[str] = set()
            review_only: set[tuple[str, str]] = set()
            review_mentions: list[ReviewMentionCandidate] = []
            for item in extraction.indicators:
                value = item.canonical_value
                itype_val = item.indicator_type.value
                is_ref = itype_val in ("url", "domain") and _is_trusted_reference(value)
                if value in known:
                    victim_only.add(value)
                    review_mentions.append(
                        ReviewMentionCandidate(
                            indicator_type=itype_val,
                            raw_value=item.raw_value,
                            canonical_value=value,
                            mention_role="victim",
                            is_victim_pii=True,
                            span_start=item.span_start,
                            span_end=item.span_end,
                            context_snippet="[VICTIM_PII_ENCRYPTED]",
                        )
                    )
                elif value not in suspect and is_ref:
                    review_only.add((itype_val, value))
                    review_mentions.append(
                        ReviewMentionCandidate(
                            indicator_type=itype_val,
                            raw_value=item.raw_value,
                            canonical_value=value,
                            mention_role="platform_reference",
                            is_victim_pii=False,
                            span_start=item.span_start,
                            span_end=item.span_end,
                            context_snippet=(
                                f"platform_reference:{itype_val}:{value}"
                                f"@{item.span_start}:{item.span_end}"
                            )[:200],
                        )
                    )
                elif value not in suspect and (
                    has_suspect_col or itype_val not in _INFRA_NO_SUSPECT_COL_TYPES
                ):
                    review_only.add((itype_val, value))
                    review_mentions.append(
                        ReviewMentionCandidate(
                            indicator_type=itype_val,
                            raw_value=item.raw_value,
                            canonical_value=value,
                            mention_role="unknown",
                            is_victim_pii=False,
                            span_start=item.span_start,
                            span_end=item.span_end,
                            context_snippet=(
                                f"unattributed:{itype_val}:{value}"
                                f"@{item.span_start}:{item.span_end}"
                            )[:200],
                        )
                    )
            for item in sorted(extraction.indicators, key=lambda i: -len(i.raw_value)):
                if item.canonical_value in victim_only:
                    redacted = redacted.replace(item.raw_value, "[REDACTED]")
            for value in victim_pii.values():
                redacted = redacted.replace(value, "[REDACTED]")
            if victim_only:
                victim_pii["restricted_identifiers"] = json.dumps(sorted(victim_only))
                victim_pii_payload = json.dumps(victim_pii, sort_keys=True)
            valid_rows.append(
                ParsedComplaintRow(
                    ncrp_id=ncrp_id,
                    content_sha256=content_sha256,
                    file_sha256=stored.sha256,
                    source_sheet=sheet_name,
                    source_row_number=row_idx,
                    narrative=redacted,
                    suspect_details=suspect_details,
                    language=extraction.language,
                    category=category,
                    district=district,
                    unit=unit,
                    loss_amount=loss_amount,
                    reported_at=reported_at,
                    victim_pii_payload=victim_pii_payload,
                    extracted_indicators=tuple(
                        i
                        for i in extraction.indicators
                        if i.canonical_value not in victim_only
                        and (i.indicator_type.value, i.canonical_value) not in review_only
                    ),
                    review_mentions=tuple(review_mentions),
                )
            )

    return PreparedBatch(
        filename=filename,
        stored_evidence=stored,
        profile_match=profile_match,
        total_rows=total_rows,
        valid_rows=tuple(valid_rows),
        rejections=tuple(rejections),
        requires_schema_confirmation=False,
    )


def _safe_csv_cell(val: object) -> str:
    s = "" if val is None else str(val)
    return f"'{s}" if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


def format_rejection_report_csv(rejections: list[dict[str, Any]] | tuple[RowRejection, ...]) -> str:
    """Render downloadable CSV rejection report (ING-5)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["sheet", "row_number", "complaint_id", "reason"])
    for item in rejections:
        if isinstance(item, RowRejection):
            sheet, row_num, cid, reason = (
                item.sheet,
                item.row_number,
                item.complaint_id,
                item.reason,
            )
        else:
            sheet = str(item.get("sheet", ""))
            row_num = int(item.get("row_number", 0))
            cid = str(item.get("complaint_id", ""))
            reason = str(item.get("reason", ""))
        writer.writerow(
            [_safe_csv_cell(sheet), row_num, _safe_csv_cell(cid), _safe_csv_cell(reason)]
        )
    return buf.getvalue()
