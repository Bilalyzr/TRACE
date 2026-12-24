"""Parametrized verification of all 11 independent monitoring diff dimensions (MO-01)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from trace_worker_core.monitoring.diff import MonitorSnapshot, compute_monitor_diff

_PAIRS_SPEC = importlib.util.spec_from_file_location(
    "mon_pairs_fixture",
    Path(__file__).resolve().parent / "fixtures" / "mon_pairs.py",
)
assert _PAIRS_SPEC is not None and _PAIRS_SPEC.loader is not None
_PAIRS_MOD = importlib.util.module_from_spec(_PAIRS_SPEC)
_PAIRS_SPEC.loader.exec_module(_PAIRS_MOD)
PAIRS = _PAIRS_MOD.PAIRS


@pytest.mark.parametrize("dimension,before,after,expect_alert", PAIRS)
def test_monitoring_dimension(
    dimension: str,
    before: MonitorSnapshot,
    after: MonitorSnapshot,
    expect_alert: bool,
) -> None:
    outcome = compute_monitor_diff(before, after)
    has_alert = len(outcome.changed_dimensions) > 0
    assert has_alert == expect_alert, (
        f"[{dimension}] expected alert={expect_alert} but got changes={outcome.changed_dimensions}"
    )
