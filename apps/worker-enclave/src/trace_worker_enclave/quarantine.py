"""Quarantine downloader & scanner integrating isolated ClamAV (3310) + YARA rules (COL-8)."""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yara


@dataclass(frozen=True)
class QuarantineResult:
    sha256: str
    filename: str
    size_bytes: int
    quarantine_path: str
    clamav_scanned: bool
    clamav_infected: bool
    clamav_signature: str | None
    yara_matches: tuple[str, ...]
    status: str  # clean | quarantined_malicious | scan_error


def _default_yara_path() -> Path | None:
    candidates = [
        Path("config/yara_rules/malware_trap.yar"),
        Path(__file__).resolve().parents[4] / "config" / "yara_rules" / "malware_trap.yar",
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def scan_bytes_yara(data: bytes, yara_path: Path | None = None) -> tuple[str, ...]:
    """Run compiled YARA rules against raw downloaded bytes."""
    rule_file = yara_path or _default_yara_path()
    if rule_file is not None and rule_file.exists():
        rules = yara.compile(filepath=str(rule_file))
    else:
        rules = yara.compile(
            source='rule EICAR { strings: $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition: $a }'
        )
    matches = rules.match(data=data)
    return tuple(str(m.rule) for m in matches)


def scan_bytes_clamav(
    data: bytes,
    *,
    host: str | None = None,
    port: int | None = None,
    timeout: float = 10.0,
) -> tuple[bool, bool, str | None]:
    """Scan bytes using ClamAV clamd INSTREAM protocol over TCP.

    Returns (scanned_ok, infected, signature).
    """
    clam_host = host or os.environ.get("TRACE_CLAMAV_HOST", "clamav")
    clam_port = port or int(os.environ.get("TRACE_CLAMAV_PORT", "3310"))
    try:
        with socket.create_connection((clam_host, clam_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"zINSTREAM\0")
            chunk_size = 65536
            for offset in range(0, len(data), chunk_size):
                chunk = data[offset : offset + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))

            chunks: list[bytes] = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
                if b"\0" in buf or b"\n" in buf:
                    break
            reply = b"".join(chunks).decode("utf-8", errors="replace").strip("\x00\r\n ")
            if reply.endswith("FOUND"):
                sig = reply.split(":", 1)[-1].removesuffix("FOUND").strip()
                return True, True, sig
            return reply == "stream: OK", False, None
    except OSError:
        return False, False, None


class QuarantineScanner:
    """Quarantines downloaded files without execution and scans with ClamAV + YARA."""

    def __init__(
        self,
        quarantine_dir: str | Path | None = None,
        *,
        clamav_host: str | None = None,
        clamav_port: int | None = None,
    ) -> None:
        base = (
            quarantine_dir
            or os.environ.get("TRACE_QUARANTINE_DIR")
            or Path(tempfile.gettempdir()) / "trace_quarantine"
        )
        self.quarantine_dir = Path(base).resolve()
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.clamav_host = clamav_host
        self.clamav_port = clamav_port

    def scan_and_quarantine(self, data: bytes, *, filename: str) -> QuarantineResult:
        digest = hashlib.sha256(data).hexdigest()
        safe_name = Path(filename).name or "download.bin"
        q_path = self.quarantine_dir / f"{digest}_{safe_name}.quarantine"
        q_path.write_bytes(data)

        yara_hits = scan_bytes_yara(data)
        clam_ok, clam_inf, clam_sig = scan_bytes_clamav(
            data, host=self.clamav_host, port=self.clamav_port
        )
        malicious = clam_inf or bool(yara_hits)
        status = (
            "quarantined_malicious"
            if malicious
            else ("clean" if clam_ok else "quarantined_unscanned")
        )

        return QuarantineResult(
            sha256=digest,
            filename=safe_name,
            size_bytes=len(data),
            quarantine_path=str(q_path),
            clamav_scanned=clam_ok,
            clamav_infected=clam_inf,
            clamav_signature=clam_sig,
            yara_matches=yara_hits,
            status=status,
        )
