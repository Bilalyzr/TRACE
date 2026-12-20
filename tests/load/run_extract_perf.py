"""Deterministic extraction throughput benchmark (< 50 ms/complaint NFR)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from trace_extract import extract_indicators

DATASET = Path(__file__).resolve().parents[2] / "eval" / "datasets" / "golden_attribution.jsonl"


def main() -> int:
    rows = [
        json.loads(line)
        for line in DATASET.read_text(encoding="utf-8").splitlines()[:1000]
        if line.strip()
    ]
    t0 = time.perf_counter()
    total_hits = 0
    for row in rows:
        hits = extract_indicators(str(row["text"]))
        total_hits += len(hits.indicators)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_row_ms = elapsed_ms / max(1, len(rows))
    print(
        json.dumps(
            {
                "narratives": len(rows),
                "total_hits": total_hits,
                "total_ms": round(elapsed_ms, 2),
                "ms_per_complaint": round(per_row_ms, 3),
                "target_ms": 50.0,
                "passed": per_row_ms < 50.0,
            },
            indent=2,
        )
    )
    return 0 if per_row_ms < 50.0 else 1


if __name__ == "__main__":
    sys.exit(main())
