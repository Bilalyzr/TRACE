"""Validate signed archive paths, complete inventories and image lock before import."""

import re
import sys
import tarfile
from pathlib import Path


def extract(archive: Path, dest: Path) -> None:
    seen = set()
    with tarfile.open(archive, "r|") as stream:
        for member in stream:
            parts = member.name.split("/")
            if (
                parts[0] != "bundle"
                or {"", ".", ".."}.intersection(parts)
                or not (member.isdir() or member.isfile())
                or member.name in seen
            ):
                raise ValueError("Invalid archive member")
            seen.add(member.name)
            stream.extract(member, dest, filter="data")
    check(dest / "bundle")


def inventory(path: Path, prefix: str) -> set[str]:
    entries = set()
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"[a-f0-9]{64}  " + re.escape(prefix) + r"([\w./-]+)", line)
        if not match or match[1] in entries:
            raise ValueError(f"Invalid or duplicate checksum in {path.name}")
        if "/blobs/sha256/" in match[1] and match[1].rsplit("/", 1)[1] != line[:64]:
            raise ValueError("OCI blob digest does not match its inventory checksum")
        entries.add(match[1])
    return entries


def check(root: Path) -> None:
    files = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    if inventory(root / "CHECKSUMS", "./") != files - {"CHECKSUMS"}:
        raise ValueError("Archive inventory mismatch")
    inputs = {p for p in files if p.startswith(("assets/", "weights/", "wheels/"))}
    if inventory(root / "SHA256SUMS", "") != inputs | {"images.lock"}:
        raise ValueError("Input inventory mismatch")
    tags = set()
    digests = set()
    lock = (root / "images.lock").read_text()
    if not lock.endswith("\n"):
        raise ValueError("Empty or unterminated lock")
    for row in lock.splitlines():
        tag, ref = row.split()
        repo = re.sub(r":[^/]+$", "", tag)
        if (
            tag in tags
            or not re.fullmatch(r"[\w./:-]+", tag)
            or not re.fullmatch(re.escape(repo) + r"@sha256:[0-9a-f]{64}", ref)
        ):
            raise ValueError("Invalid repository, digest or duplicate image")
        tags.add(tag)
        digests.add(ref.split("@sha256:")[1])
    if {p.name for p in (root / "images").iterdir()} != digests:
        raise ValueError("Image inventory mismatch")


if __name__ == "__main__":
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
