"""Synthetic provider bytes are never executed or loaded as plugins."""

import base64
import hashlib
import zipfile
from pathlib import Path

import pytest
from scripts.check_provider_mirror import verify
from scripts.check_render import SOURCES, check_config_maps

NAME = "terraform-provider-aws_v5.100.0_x5"
HEADER = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"


@pytest.mark.parametrize("key", SOURCES)
def test_profile_checks_rendered_security_config(key):
    root = Path(__file__).resolve().parents[2]
    index = {
        ("ConfigMap", *location): {
            "data": {Path(f).name: (root / f).read_text(encoding="utf-8") for f in files}
        }
        for location, files in SOURCES.items()
    }
    check_config_maps(index)
    config = index["ConfigMap", *key]
    name = next(iter(config["data"]))
    config["data"][name] += "synthetic change"
    with pytest.raises(SystemExit, match="Drift"):
        check_config_maps(index)
    del config["data"][name]
    with pytest.raises(SystemExit, match="Unexpected files"):
        check_config_maps(index)


def fixture(root, layout, contents=HEADER):
    mirror = root / "mirror"
    package = mirror / "registry.opentofu.org/hashicorp/aws"
    package.mkdir(parents=True)
    if layout == "packed":
        target = package / "terraform-provider-aws_5.100.0_linux_amd64.zip"
        with zipfile.ZipFile(target, "w") as bundle:
            bundle.writestr(NAME, contents)
        pin = "zh:" + hashlib.sha256(target.read_bytes()).hexdigest()
    else:
        target = package / "5.100.0/linux_amd64" / NAME
        target.parent.mkdir(parents=True)
        target.write_bytes(contents)
        inventory = f"{hashlib.sha256(contents).hexdigest()}  {NAME}\n"
        pin = "h1:" + base64.b64encode(hashlib.sha256(inventory.encode()).digest()).decode()
    lock = root / ".terraform.lock.hcl"
    lock.write_text(
        'provider "registry.opentofu.org/hashicorp/aws" {\n'
        ' version = "5.100.0"\n constraints = "~> 5.90"\n'
        f' hashes = [\n "{pin}",\n ]\n}}\n'
    )
    return mirror, lock, target


@pytest.mark.parametrize("layout", ["packed", "unpacked"])
def test_approved_hash_and_modified_provider(tmp_path, layout):
    mirror, lock, target = fixture(tmp_path, layout)
    result = verify(mirror, lock)
    assert result["version"] == "5.100.0"
    assert result["lock_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()
    assert str(tmp_path) not in str(result)
    target.write_bytes(target.read_bytes() + b"x")
    with pytest.raises(ValueError, match="does not match"):
        verify(mirror, lock)


@pytest.mark.parametrize("layout", ["packed", "unpacked"])
def test_wrong_platform_even_with_matching_pin(tmp_path, layout):
    mirror, lock, _ = fixture(tmp_path, layout, HEADER[:-2] + b"\xb7\x00")
    with pytest.raises(ValueError, match="amd64 executable"):
        verify(mirror, lock)


@pytest.mark.parametrize("fault", ["missing", "extra", "mixed", "provider", "version"])
def test_unapproved_mirror(tmp_path, fault):
    mirror, lock, target = fixture(tmp_path, "packed")
    if fault == "missing":
        target.unlink()
    elif fault == "extra":
        (mirror / "other.zip").write_bytes(b"x")
    elif fault == "mixed":
        (target.parent / "5.100.0/linux_amd64").mkdir(parents=True)
    elif fault == "provider":
        lock.write_text(lock.read_text().replace("hashicorp/aws", "unknown/provider"))
    else:
        lock.write_text(lock.read_text().replace("5.100.0", "5.101.0"))
    with pytest.raises(ValueError):
        verify(mirror, lock)
