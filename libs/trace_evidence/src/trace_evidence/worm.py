"""Content-addressed WORM immutable storage for raw ingested files and artifacts (ING-2)."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class StoredEvidence:
    """Metadata returned after writing an immutable content-addressed object."""

    sha256: str
    storage_uri: str
    size_bytes: int
    created: bool


class WORMStore:
    """Content-addressed write-once read-many local evidence store."""

    def __init__(self, root_dir: str | Path | None = None) -> None:
        base = root_dir or os.environ.get("TRACE_EVIDENCE_DIR") or "./data/evidence"
        self.root = Path(base).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def write_bytes(self, data: bytes, *, namespace: str = "raw", ext: str = "") -> StoredEvidence:
        """Hash bytes with SHA-256 and persist immutably if not already present."""
        digest = hashlib.sha256(data).hexdigest()
        suffix = f".{ext.lstrip('.')}" if ext else ""
        shard_dir = self.root / namespace / digest[:2] / digest[2:4]
        shard_dir.mkdir(parents=True, exist_ok=True)
        target = shard_dir / f"{digest}{suffix}"

        if target.exists():
            existing_digest = hashlib.sha256(target.read_bytes()).hexdigest()
            if existing_digest != digest:
                raise OSError(f"WORM integrity mismatch on existing object {target}")
            return StoredEvidence(
                sha256=digest,
                storage_uri=target.as_uri(),
                size_bytes=len(data),
                created=False,
            )

        tmp_target = shard_dir / f".{digest}.tmp"
        tmp_target.write_bytes(data)
        tmp_target.replace(target)
        with contextlib.suppress(OSError):
            target.chmod(stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)

        return StoredEvidence(
            sha256=digest,
            storage_uri=target.as_uri(),
            size_bytes=len(data),
            created=True,
        )

    def read_verified(self, storage_uri_or_path: str | Path, expected_sha256: str) -> bytes:
        """Read bytes from WORM store and verify SHA-256 digest."""
        path_str = str(storage_uri_or_path)
        if path_str.startswith("file:///"):
            from urllib.parse import unquote, urlparse

            parsed = urlparse(path_str)
            raw_path = unquote(parsed.path)
            if os.name == "nt" and raw_path.startswith("/"):
                raw_path = raw_path[1:]
            path = Path(raw_path)
        else:
            path = Path(path_str)

        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected_sha256:
            raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual}")
        return data
