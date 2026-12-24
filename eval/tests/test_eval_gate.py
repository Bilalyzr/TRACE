"""Pytest gate ensuring offline golden attribution metrics never regress (MDL-3)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from eval.run_eval import DEFAULT_DATASET, evaluate_dataset


def test_golden_attribution_eval_gate(tmp_path: Path) -> None:
    report = asyncio.run(evaluate_dataset(DEFAULT_DATASET, reports_dir=tmp_path))
    assert report["samples"] >= 250
    assert report["hallucination_rejection_rate"] == 1.0
    assert report["victim_to_indicator_leaks"] == 0
    assert report["victim_to_suspect_error_rate"] <= 0.01
    assert report["gate_passed"] is True
