"""Shared runtime connector configuration parsing, validation, and enclave handoff."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

MOCK_CONNECTOR_NAMES = frozenset({"mock_domain_intel", "mock_blacklist"})


def parse_connectors_config(
    payload: dict[str, Any],
    *,
    allow_mocks: bool = False,
) -> dict[str, bool]:
    """Extract {connector_name: enabled} from Config Console payload with mock guard."""
    overrides: dict[str, bool] = {}

    raw_list = payload.get("connectors")
    if isinstance(raw_list, list):
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            if not name or not isinstance(entry.get("enabled"), bool):
                raise ValueError(f"Invalid connector entry: {entry!r}")
            tier = str(entry.get("feed_tier") or "").strip().lower()
            is_mock = tier == "mock" or name in MOCK_CONNECTOR_NAMES
            if entry["enabled"] and is_mock and not allow_mocks:
                raise ValueError(
                    f"Mock connector '{name}' cannot be enabled when operational mode is active"
                )
            overrides[name] = entry["enabled"]

    raw_map = payload.get("enabled")
    if isinstance(raw_map, dict):
        for key, val in raw_map.items():
            name = str(key).strip()
            if not name or not isinstance(val, bool):
                raise ValueError(f"Invalid connector toggle for '{name}'")
            if val and name in MOCK_CONNECTOR_NAMES and not allow_mocks:
                raise ValueError(
                    f"Mock connector '{name}' cannot be enabled when operational mode is active"
                )
            overrides[name] = val

    return overrides


def write_connectors_runtime_config(
    payload: dict[str, Any],
    *,
    path: str | Path | None = None,
    allow_mocks: bool = False,
) -> Path | None:
    """Atomically write validated connector overrides for worker-enclave read-only pickup."""
    target_raw = str(path or os.environ.get("TRACE_CONNECTORS_CONFIG_PATH") or "").strip()
    if not target_raw:
        return None
    overrides = parse_connectors_config(payload, allow_mocks=allow_mocks)
    target = Path(target_raw)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(
        {"enabled": overrides, "allow_mocks": allow_mocks},
        sort_keys=True,
        indent=2,
    ).encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, suffix=".tmp") as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, target)
    return target


def load_connectors_overrides(
    path: str | Path | None = None,
    *,
    allow_mocks: bool | None = None,
) -> dict[str, bool]:
    """Load runtime connector overrides written by Config Console (fail-safe to {})."""
    target_raw = str(path or os.environ.get("TRACE_CONNECTORS_CONFIG_PATH") or "").strip()
    if not target_raw:
        return {}
    target = Path(target_raw)
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    effective_allow_mocks = (
        allow_mocks
        if allow_mocks is not None
        else (os.environ.get("TRACE_ENABLE_MOCK_CONNECTORS") == "1")
    )
    try:
        return parse_connectors_config(raw, allow_mocks=effective_allow_mocks)
    except ValueError:
        # Operational enclave refuses mock toggles even if a config file requests them.
        safe_raw = dict(raw)
        if isinstance(safe_raw.get("enabled"), dict):
            safe_raw["enabled"] = {
                k: v for k, v in safe_raw["enabled"].items() if k not in MOCK_CONNECTOR_NAMES
            }
        if isinstance(safe_raw.get("connectors"), list):
            safe_raw["connectors"] = [
                c
                for c in safe_raw["connectors"]
                if isinstance(c, dict)
                and str(c.get("name", "")) not in MOCK_CONNECTOR_NAMES
                and str(c.get("feed_tier", "")).lower() != "mock"
            ]
        return parse_connectors_config(safe_raw, allow_mocks=False)
