"""Validate release inputs without network access before copying any images."""

import hashlib
import re
import sys
import tarfile
from pathlib import Path

import yaml


def require(ok: object, message: str) -> None:
    if not ok:
        raise SystemExit(message)


def scan(node: object) -> set[str]:
    if isinstance(node, dict):
        result = {node["image"]} if isinstance(node.get("image"), str) else set()
        for child in node.values():
            result.update(scan(child))
        return result
    if isinstance(node, list):
        return set().union(*(scan(c) for c in node))
    return set()


def check_archive(path: Path, name: str, weight_format: str = "safetensors") -> None:
    seen = set()
    weights = False
    with tarfile.open(path, "r|") as archive:
        for member in archive:
            parts = member.name.split("/")
            require("\\" not in member.name and ":" not in member.name, member.name)
            require(parts[0] == name and not {"", ".", ".."}.intersection(parts), member.name)
            require(member.isdir() or (member.isfile() and len(parts) > 1), member.name)
            require(member.name not in seen, f"Duplicate member {member.name}")
            seen.add(member.name)
            if member.isfile() and member.size and member.name.endswith("." + weight_format):
                weights = True
    require(weights, f"No model weights in {name}")


def check_models(src: Path) -> None:
    require(
        not src.is_symlink() and not any(p.is_symlink() for p in src.rglob("*")), "Links forbidden"
    )
    manifest = yaml.safe_load(Path("models/manifest.yaml").read_text())["models"]
    pins = {m["id"]: m["weights_sha256"] for m in manifest}
    require(len(pins) == len(manifest), "Duplicate model IDs")
    for m in manifest:
        for field in (
            "license",
            "tokenizer",
            "weight_format",
            "reviewer",
            "name",
            "version",
            "quantization",
            "runtime",
        ):
            require(
                str(m.get(field) or "").strip().lower()
                not in ("", "pending", "unknown", "pending-hardware-profile"),
                f"{m['id']}: missing {field}",
            )
        require(
            re.fullmatch(r"[0-9a-f]{40}", str(m.get("revision"))), f"Missing revision for {m['id']}"
        )
    needed = {"Qwen3-14B", "Qwen3-32B", "Qwen2.5-VL-7B-Instruct", "bge-m3"}
    require(needed <= pins.keys(), f"Unpinned models: {sorted(needed - pins.keys())}")
    for name, digest in pins.items():
        require(re.fullmatch(r"[\w-][\w.-]*", name), "Invalid model ID")
        require(
            re.fullmatch(r"[a-f0-9]{64}", str(digest))
            and digest != hashlib.sha256(b"").hexdigest(),
            f"Unapproved digest for {name}",
        )
        path = src / "weights" / f"{name}.tar"
        require(path.is_file() and path.stat().st_size > 0, f"Missing model {name}")
        with path.open("rb") as stream:
            require(
                hashlib.file_digest(stream, "sha256").hexdigest() == digest, f"Bad model {name}"
            )
        fmt = next(m["weight_format"] for m in manifest if m["id"] == name)
        require(fmt in ("safetensors", "bin"), f"Unsupported weight format for {name}")
        check_archive(path, name, fmt)
    require(
        {p.name for p in (src / "weights").iterdir()} == {f"{n}.tar" for n in pins},
        "Unexpected weights",
    )


def check(src: Path, renders: list[str]) -> None:
    check_models(src)
    for pattern in [
        "wheels/boto3-*.whl",
        "assets/clamav/*.c?d",
        "assets/ca.pem",
        "assets/operator-images.txt",
        "assets/NotoSansTamil*.ttf",
        "assets/ifsc.json",
        "assets/GeoLite2-ASN.mmdb",
        "assets/GeoLite2-City.mmdb",
        "assets/runsc",
    ]:
        require(any(p.is_file() and p.stat().st_size for p in src.glob(pattern)), pattern)
    listed = set()
    for line in (src / "SHA256SUMS").read_text().splitlines():
        entry = re.fullmatch(r"[a-f0-9]{64}  ([\w./-]+)", line)
        if not entry:
            raise SystemExit("Invalid SHA256SUMS entry")
        require(entry[1] not in listed, "Duplicate checksum")
        listed.add(entry[1])
    expected = {
        str(p.relative_to(src).as_posix())
        for d in ("assets", "weights", "wheels")
        for p in (src / d).rglob("*")
        if p.is_file()
    }
    require(listed == expected | {"images.lock"}, "Incomplete or unsafe input checksums")
    images = set((src / "assets/operator-images.txt").read_text().splitlines())
    images.update(
        scan(yaml.safe_load(Path("deploy/compose/docker-compose.yml").read_text(encoding="utf-8")))
    )
    for path in renders:
        for doc in yaml.safe_load_all(Path(path).read_text()):
            images.update(scan(doc))
    locked = set()
    raw = (src / "images.lock").read_text()
    require(raw.endswith("\n"), "Missing final newline in images.lock")
    for line in raw.splitlines():
        tag, ref = line.split()
        repo = re.sub(r":[^/]+$", "", tag)
        require(ref.split("@")[0] == repo, f"Repository mismatch for {tag}")
        require(re.fullmatch(r"[\w./:-]+@sha256:[0-9a-f]{64}", ref), ref)
        require(tag not in locked and re.fullmatch(r"[\w./:-]+", tag), tag)
        locked.add(tag)
    require(images <= locked, f"Unpinned images: {sorted(images - locked)}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--models-only"]:
        check_models(Path(sys.argv[2]))
    else:
        check(Path(sys.argv[1]), sys.argv[2:])
