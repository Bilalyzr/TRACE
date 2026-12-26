"""Content-addressed WORM immutable storage and S3-Object-Lock-ready abstraction (EVD-1, EVD-6)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from .rgw import LockedBucket


@dataclass(frozen=True)
class StoredEvidence:
    """Metadata returned after writing an immutable content-addressed object."""

    sha256: str
    storage_uri: str
    storage_key: str
    size_bytes: int
    created: bool


class EvidenceStorageBackend(Protocol):
    """Storage abstraction supporting local WORM filesystem (MVP) and Ceph RGW S3 Object Lock."""

    def write_bytes(
        self,
        data: bytes,
        *,
        namespace: str = "evidence",
        ext: str = "",
        retention_days: int = 365,
        legal_hold: bool = False,
    ) -> StoredEvidence: ...

    def read_verified(self, storage_uri_or_key: str, expected_sha256: str) -> bytes: ...

    def set_legal_hold(
        self, storage_key: str, *, legal_hold: bool, retention_days: int
    ) -> dict[str, object]: ...


class WORMStore:
    """Content-addressed write-once read-many store (<root>/<sha256[:2]>/<sha256>)."""

    def __init__(self, root_dir: str | Path | None = None) -> None:
        base = root_dir or os.environ.get("TRACE_EVIDENCE_DIR") or "./data/evidence"
        self.root = Path(base).resolve()
        backend = os.getenv("TRACE_EVIDENCE_BACKEND", "local")
        if backend not in {"local", "rgw"}:
            raise ValueError("Unknown evidence backend")
        self.remote = LockedBucket() if backend == "rgw" else None
        if not self.remote:
            self.root.mkdir(parents=True, exist_ok=True)

    def _key_to_path(self, storage_key: str) -> Path:
        raw = Path(storage_key)
        if raw.is_absolute() or ".." in raw.parts:
            raise ValueError(f"Evidence path escapes WORM root: {storage_key}")
        candidate = (self.root / raw).resolve()
        if not candidate.is_relative_to(self.root):
            raise ValueError(f"Evidence path escapes WORM root: {storage_key}")
        return candidate

    def write_bytes(
        self,
        data: bytes,
        *,
        namespace: str = "evidence",
        ext: str = "",
        retention_days: int = 365,
        legal_hold: bool = False,
    ) -> StoredEvidence:
        """Hash bytes with SHA-256 and persist immutably at <root>/<sha256[:2]>/<sha256>."""
        digest = hashlib.sha256(data).hexdigest()
        if (
            Path(namespace).is_absolute()
            or ".." in Path(namespace).parts
            or (ext and not ext.lstrip(".").isalnum())
        ):
            raise ValueError("Invalid evidence path")
        suffix = f".{ext.lstrip('.')}" if ext else ""
        # EVD-1 layout: <root>/<sha256[:2]>/<sha256> (with optional namespace prefix)
        rel_dir = Path(digest[:2]) if namespace == "evidence" else Path(namespace) / digest[:2]
        shard_dir = self.root / rel_dir

        filename = f"{digest}{suffix}"
        target = shard_dir / filename
        storage_key = str(rel_dir / filename).replace("\\", "/")
        if self.remote:
            if any(c in storage_key for c in "?#%"):
                raise ValueError("Invalid object key")
            uri = self.remote.put(storage_key, data, retention_days, legal_hold)
            return StoredEvidence(
                sha256=digest, storage_uri=uri, storage_key=uri, size_bytes=len(data), created=True
            )
        shard_dir.mkdir(parents=True, exist_ok=True)
        meta_path = shard_dir / f"{filename}.meta.json"

        if target.exists():
            existing_digest = hashlib.sha256(target.read_bytes()).hexdigest()
            if existing_digest != digest:
                raise OSError(f"WORM integrity mismatch on existing object {target}")
            return StoredEvidence(
                sha256=digest,
                storage_uri=target.as_uri(),
                storage_key=storage_key,
                size_bytes=len(data),
                created=False,
            )

        # Atomic no-replace publication even when writers race.
        with tempfile.NamedTemporaryFile(dir=shard_dir, delete=False) as handle:
            tmp_target = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            try:
                os.link(tmp_target, target)
            except FileExistsError:
                if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                    raise OSError("Concurrent evidence integrity failure") from None
                return StoredEvidence(
                    sha256=digest,
                    storage_uri=target.as_uri(),
                    storage_key=storage_key,
                    size_bytes=len(data),
                    created=False,
                )
        finally:
            tmp_target.unlink()
        target.chmod(stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)

        retention_until = (datetime.now(UTC) + timedelta(days=retention_days)).isoformat()
        meta_path.write_text(
            json.dumps(
                {
                    "sha256": digest,
                    "size_bytes": len(data),
                    "legal_hold": legal_hold,
                    "retention_until": retention_until,
                    "created_at": datetime.now(UTC).isoformat(),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        return StoredEvidence(
            sha256=digest,
            storage_uri=target.as_uri(),
            storage_key=storage_key,
            size_bytes=len(data),
            created=True,
        )

    def _resolve_path(self, storage_uri_or_key: str | Path) -> Path:
        path_str = str(storage_uri_or_key)
        if path_str.startswith("file:///"):
            from urllib.parse import unquote, urlparse

            parsed = urlparse(path_str)
            raw_path = unquote(parsed.path)
            if os.name == "nt" and raw_path.startswith("/"):
                raw_path = raw_path[1:]
            candidate = Path(raw_path)
        else:
            candidate = Path(path_str)
            if not candidate.is_absolute():
                resolved = self._key_to_path(path_str)
                self._reject_symlinks(resolved)
                return resolved
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self.root):
            raise ValueError(f"Evidence path escapes WORM root: {path_str}")
        self._reject_symlinks(candidate)
        return resolved

    def _reject_symlinks(self, path: Path) -> None:
        rel = path.resolve().relative_to(self.root)
        cur = self.root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink disallowed in WORM path: {cur}")

    def read_verified(self, storage_uri_or_key: str | Path, expected_sha256: str) -> bytes:
        """Read bytes from WORM store and verify SHA-256 digest."""
        if self.remote:
            return self.remote.read(str(storage_uri_or_key), expected_sha256)
        path = self._resolve_path(storage_uri_or_key)
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected_sha256:
            raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual}")
        return data

    def set_legal_hold(
        self, storage_uri_or_key: str, *, legal_hold: bool, retention_days: int = 365
    ) -> dict[str, object]:
        """Update retention and legal_hold metadata flag without mutating artefact bytes."""
        if self.remote:
            return self.remote.hold(storage_uri_or_key, legal_hold, retention_days)
        path = self._resolve_path(storage_uri_or_key)
        meta_path = Path(f"{path}.meta.json")
        meta: dict[str, object] = {}
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["legal_hold"] = legal_hold
        new_until = datetime.now(UTC) + timedelta(days=retention_days)
        existing_raw = meta.get("retention_until")
        if isinstance(existing_raw, str):
            try:
                existing_dt = datetime.fromisoformat(existing_raw.replace("Z", "+00:00"))
                if existing_dt.tzinfo is None:
                    existing_dt = existing_dt.replace(tzinfo=UTC)
                if existing_dt > new_until:
                    new_until = existing_dt
            except ValueError:
                pass
        meta["retention_until"] = new_until.isoformat()
        meta["updated_at"] = datetime.now(UTC).isoformat()
        meta_path.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        return meta
