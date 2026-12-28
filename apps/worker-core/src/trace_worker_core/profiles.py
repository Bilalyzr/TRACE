"""Column mapping profile loader, encoding detector, and fast Excel/CSV reader."""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import polars as pl
import yaml
from charset_normalizer import from_bytes
from python_calamine import CalamineWorkbook
from rapidfuzz import fuzz


@dataclass(frozen=True)
class MappingProfile:
    """Configurable column mapping profile for NCRP / CCW imports (ING-3)."""

    profile_id: str
    display_name: str
    required_fields: dict[str, tuple[str, ...]]
    optional_fields: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class ProfileMatch:
    """Matched column mapping profile and header-to-field mapping."""

    profile: MappingProfile
    confidence: float
    schema_fingerprint: str
    column_map: dict[str, str]
    missing_required: tuple[str, ...]


@dataclass(frozen=True)
class SheetFrame:
    """Parsed tabular sheet with lineage metadata."""

    sheet_name: str
    dataframe: pl.DataFrame


def load_mapping_profiles(profiles_dir: str | Path | None = None) -> list[MappingProfile]:
    candidates = [
        Path(profiles_dir) if profiles_dir else None,
        Path("config/mapping_profiles"),
        Path(__file__).resolve().parents[4] / "config" / "mapping_profiles",
    ]
    resolved: Path | None = None
    for cand in candidates:
        if cand is not None and cand.is_dir():
            resolved = cand
            break
    if resolved is None:
        return []

    profiles: list[MappingProfile] = []
    for yaml_path in sorted(resolved.glob("*.yaml")):
        raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
        req = {
            str(k): tuple(str(x) for x in v) for k, v in (raw.get("required_fields") or {}).items()
        }
        opt = {
            str(k): tuple(str(x) for x in v) for k, v in (raw.get("optional_fields") or {}).items()
        }
        profiles.append(
            MappingProfile(
                profile_id=str(raw["profile_id"]),
                display_name=str(raw.get("display_name", raw["profile_id"])),
                required_fields=req,
                optional_fields=opt,
            )
        )
    return profiles


def decode_csv_bytes(raw_bytes: bytes) -> str:
    """Detect encoding (UTF-8, UTF-16, Windows-1252) and decode CSV to UTF-8 text."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig")
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_bytes.decode("utf-16")
    for enc in ("utf-8", "cp1252"):
        try:
            return raw_bytes.decode(enc)
        except UnicodeDecodeError:
            continue
    best = from_bytes(raw_bytes).best()
    if best is not None:
        return str(best)
    return raw_bytes.decode("utf-8", errors="replace")


def read_tabular_sheets(raw_bytes: bytes, filename: str) -> list[SheetFrame]:
    """Read .xlsx, .xls (via python-calamine), or .csv (via polars) into DataFrames."""
    lower = filename.lower()
    if lower.endswith((".xlsx", ".xls", ".xlsm")):
        wb = CalamineWorkbook.from_filelike(io.BytesIO(raw_bytes))
        sheets: list[SheetFrame] = []
        for sheet_name in wb.sheet_names:
            rows = wb.get_sheet_by_name(sheet_name).to_python(skip_empty_area=False)
            if not rows:
                continue
            headers = [
                str(col).strip() if col is not None else f"col_{i}" for i, col in enumerate(rows[0])
            ]
            data_rows = rows[1:]
            if not data_rows:
                continue
            columns: dict[str, list[Any]] = {h: [] for h in headers}
            num_cols = len(headers)
            for row in data_rows:
                for idx in range(num_cols):
                    val = row[idx] if idx < len(row) else None
                    columns[headers[idx]].append("" if val is None else str(val))
            df = pl.DataFrame(columns, strict=False)
            sheets.append(SheetFrame(sheet_name=str(sheet_name), dataframe=df))
        return sheets

    if lower.endswith(".csv"):
        text = decode_csv_bytes(raw_bytes)
        df = pl.read_csv(io.StringIO(text), infer_schema_length=0, null_values=[""])
        df = df.with_columns([pl.col(c).fill_null("") for c in df.columns])
        return [SheetFrame(sheet_name="csv", dataframe=df)]

    raise ValueError(f"Unsupported file format for '{filename}'; expected .xlsx, .xls, or .csv")


def compute_schema_fingerprint(headers: list[str]) -> str:
    """Deterministic SHA-256 of normalized header set for first-seen schema detection."""
    canon = "|".join(sorted(h.strip().lower() for h in headers if h.strip()))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def match_mapping_profile(
    headers: list[str],
    profiles: list[MappingProfile],
    *,
    forced_profile_id: str | None = None,
) -> ProfileMatch:
    """Match input columns to the best MappingProfile using RapidFuzz similarity."""
    if not profiles:
        raise ValueError("No mapping profiles configured in config/mapping_profiles/")

    candidates = (
        [p for p in profiles if p.profile_id == forced_profile_id]
        if forced_profile_id
        else profiles
    )
    if not candidates:
        raise ValueError(f"Mapping profile '{forced_profile_id}' not found")

    fingerprint = compute_schema_fingerprint(headers)
    best_match: ProfileMatch | None = None

    for profile in candidates:
        col_map: dict[str, str] = {}
        used_headers: set[str] = set()
        used_fields: set[str] = set()
        scores: list[float] = []

        # Score all (field, header) candidate pairs globally so exact matches (100.0)
        # always win over lower-scoring fuzzy matches (e.g., 'Complainant Email' must
        # bind to victim_email=100.0, never greedily to reported_at='Complaint Date').
        all_fields = {**profile.required_fields, **profile.optional_fields}
        candidates_scored: list[tuple[float, int, str, str]] = []
        for canonical_field, aliases in all_fields.items():
            req_prio = 1 if canonical_field in profile.required_fields else 0
            for header in headers:
                h_norm = header.strip().lower()
                best_pair = 0.0
                for alias in aliases:
                    a_norm = alias.strip().lower()
                    if h_norm == a_norm:
                        pair_score = 100.0
                    else:
                        pair_score = float(fuzz.token_sort_ratio(h_norm, a_norm))
                    if pair_score > best_pair:
                        best_pair = pair_score
                if best_pair >= 70.0:
                    candidates_scored.append((best_pair, req_prio, canonical_field, header))

        candidates_scored.sort(key=lambda item: (-item[0], -item[1], item[2], item[3]))
        for pair_score, _req_prio, canonical_field, header in candidates_scored:
            if canonical_field in used_fields or header in used_headers:
                continue
            col_map[canonical_field] = header
            used_fields.add(canonical_field)
            used_headers.add(header)
            scores.append(pair_score)

        missing = tuple(f for f in profile.required_fields if f not in col_map)
        avg_conf = (sum(scores) / len(scores)) if scores else 0.0
        # Penalize profiles missing required fields
        effective_score = avg_conf - (len(missing) * 25.0)

        candidate_match = ProfileMatch(
            profile=profile,
            confidence=round(max(0.0, avg_conf), 2),
            schema_fingerprint=fingerprint,
            column_map=col_map,
            missing_required=missing,
        )
        if best_match is None:
            best_match = candidate_match
        else:
            best_eff = best_match.confidence - (len(best_match.missing_required) * 25.0)
            if effective_score > best_eff:
                best_match = candidate_match

    assert best_match is not None
    return best_match
