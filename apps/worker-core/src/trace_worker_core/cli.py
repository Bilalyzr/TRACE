"""CLI utilities for worker-core (CCW legacy seed import & watchlist permutations)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from trace_domain import IndicatorType, RegistryStatus
from trace_extract import LookalikeEngine, canonicalize_indicator
from trace_worker_core.profiles import read_tabular_sheets


def parse_legacy_seed_rows(file_path: Path) -> list[dict[str, str]]:
    """Parse legacy CCW CSV/XLSX seed list into validated canonical indicator records."""
    raw = file_path.read_bytes()
    sheets = read_tabular_sheets(raw, file_path.name)
    if not sheets:
        return []

    records: list[dict[str, str]] = []
    for sf in sheets:
        for row in sf.dataframe.iter_rows(named=True):
            raw_type = str(row.get("indicator_type") or row.get("type") or "domain").strip().lower()
            raw_val = str(row.get("value") or row.get("indicator") or "").strip()
            raw_status = (
                str(
                    row.get("registry_status")
                    or row.get("status")
                    or RegistryStatus.BLACKLISTED.value
                )
                .strip()
                .lower()
            )
            if not raw_val:
                continue
            try:
                itype = IndicatorType(raw_type)
            except ValueError:
                itype = IndicatorType.OTHER
            canon = canonicalize_indicator(itype, raw_val)
            if canon is None:
                continue
            try:
                reg_status = RegistryStatus(raw_status)
            except ValueError:
                reg_status = RegistryStatus.PREVIOUSLY_REPORTED
            records.append(
                {
                    "indicator_type": itype.value,
                    "canonical_value": canon,
                    "registry_status": reg_status.value,
                    "admiralty_grade": str(row.get("admiralty_grade") or "B2"),
                }
            )
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TRACE worker-core CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    seed_p = sub.add_parser("seed-preview", help="Validate legacy CCW CSV/XLSX seed file")
    seed_p.add_argument("path", type=Path)

    lka_p = sub.add_parser("watchlist-scan", help="Generate proactive watchlist permutations")
    lka_p.add_argument("--max-per-brand", type=int, default=100)

    args = parser.parse_args(argv)
    if args.cmd == "seed-preview":
        recs = parse_legacy_seed_rows(args.path)
        print(json.dumps({"count": len(recs), "sample": recs[:5]}, indent=2))
        return 0
    if args.cmd == "watchlist-scan":
        engine = LookalikeEngine()
        perms = engine.generate_watchlist_permutations(max_per_brand=args.max_per_brand)
        summary = {k: len(v) for k, v in perms.items()}
        print(json.dumps({"watchlist_counts": summary}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
