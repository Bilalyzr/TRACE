"""Optional watched-folder ingestion daemon (ING-8) gated behind config flag."""

from __future__ import annotations

import asyncio
import hashlib
import os
import shutil
from collections.abc import Awaitable, Callable
from pathlib import Path

SUPPORTED_EXTENSIONS = {".xlsx", ".xls", ".csv"}


def is_watch_folder_enabled() -> bool:
    return os.environ.get("TRACE_WATCH_FOLDER_ENABLED", "false").lower() in ("1", "true", "yes")


async def poll_watch_folder_once(
    watch_dir: str | Path,
    handler: Callable[[Path, bytes], Awaitable[None]],
) -> int:
    """Scan watch_dir once for new NCRP/CCW files and archive processed copies."""
    root = Path(watch_dir)
    if not root.exists():
        return 0
    processed_dir = root / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)

    processed_count = 0
    for entry in sorted(root.iterdir()):
        if not entry.is_file() or entry.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        data = entry.read_bytes()
        await handler(entry, data)
        dest = processed_dir / entry.name
        if dest.exists():
            digest = hashlib.sha256(data).hexdigest()[:12]
            dest = processed_dir / f"{entry.stem}-{digest}{entry.suffix}"
        shutil.move(str(entry), str(dest))
        processed_count += 1
    return processed_count


async def run_watch_daemon(
    watch_dir: str | Path,
    handler: Callable[[Path, bytes], Awaitable[None]],
    *,
    poll_interval_seconds: float = 5.0,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Poll watch_dir continuously while TRACE_WATCH_FOLDER_ENABLED is true."""
    if not is_watch_folder_enabled():
        return
    while stop_event is None or not stop_event.is_set():
        await poll_watch_folder_once(watch_dir, handler)
        await asyncio.sleep(poll_interval_seconds)
