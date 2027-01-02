"""Check the Linux provider against the reviewed TRACE dependency lock."""

import base64
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path


def check_header(header):
    if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
        raise ValueError("Expected Linux amd64 executable")


def verify(mirror: Path, lock: Path) -> dict[str, str]:
    raw = lock.read_bytes()
    # Only the current single-provider lock format is supported. Fail on new providers.
    match = re.fullmatch(
        r'(?:#[^\n]*\n|\s)*provider "registry\.opentofu\.org/hashicorp/aws"\s*'
        r'\{\s*version\s*=\s*"(\d+\.\d+\.\d+)"\s*'
        r'constraints\s*=\s*"[^"]+"\s*hashes\s*=\s*\[([^\]]+)\]\s*\}\s*',
        raw.decode("utf-8"),
    )
    if not match:
        raise ValueError("Unexpected provider lock format or provider set")
    version, hashes = match.groups()
    allowed = set(re.findall(r'^\s*"zh:([0-9a-f]{64})",?\s*$', hashes, re.MULTILINE))
    package = mirror / "registry.opentofu.org/hashicorp/aws"
    archive = package / f"terraform-provider-aws_{version}_linux_amd64.zip"
    unpacked = package / version / "linux_amd64"
    if not mirror.is_dir() or mirror.is_symlink() or archive.is_file() == unpacked.is_dir():
        raise ValueError("Expected one Linux amd64 AWS mirror format")
    files = {}
    for entry in mirror.rglob("*"):
        if entry.is_symlink() or not (entry.is_dir() or entry.is_file()):
            raise ValueError("Unexpected mirror entry")
        if entry.is_dir():
            continue
        if entry.is_relative_to(unpacked):
            files[entry.relative_to(unpacked).as_posix()] = entry
        elif entry not in (archive, package / "index.json", package / f"{version}.json"):
            raise ValueError("Unexpected mirror entry")
    report = {
        "provider": "registry.opentofu.org/hashicorp/aws",
        "version": version,
        "platform": "linux_amd64",
        "lock_sha256": hashlib.sha256(raw).hexdigest(),
    }
    binary = re.compile(r"terraform-provider-aws(?:_v" + re.escape(version) + r"(_x\d+)?)?")
    if unpacked.is_dir():
        # OpenTofu h1 uses the Go dirhash.Hash1 sorted file inventory.
        total = hashlib.sha256()
        for name, path in sorted(files.items()):
            if "\n" in name:
                raise ValueError("Invalid provider filename")
            with path.open("rb") as stream:
                value = hashlib.file_digest(stream, "sha256").hexdigest()
            total.update(f"{value}  {name}\n".encode())
        h1 = "h1:" + base64.b64encode(total.digest()).decode("ascii")
        if not re.search(r'^\s*"' + re.escape(h1) + r'",?\s*$', hashes, re.MULTILINE):
            raise ValueError("Provider directory does not match the lock")
        matches = [path for name, path in files.items() if binary.fullmatch(name)]
        if len(matches) != 1:
            raise ValueError("Expected one provider executable")
        with matches[0].open("rb") as stream:
            check_header(stream.read(20))
        return {**report, "directory_h1": h1}
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest not in allowed:
            raise ValueError("Provider archive does not match the lock")
        with zipfile.ZipFile(stream) as bundle:
            entries = [item for item in bundle.infolist() if binary.fullmatch(item.filename)]
            if len(entries) != 1:
                raise ValueError("Expected one provider executable")
            with bundle.open(entries[0]) as executable:
                check_header(executable.read(20))
    return {**report, "archive_sha256": digest}


if __name__ == "__main__":
    print(
        json.dumps(
            verify(Path(sys.argv[1]), Path("deploy/tofu/.terraform.lock.hcl")), sort_keys=True
        )
    )
