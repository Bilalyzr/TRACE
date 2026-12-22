"""Synthetic checks for deployment and offline release controls."""

import hashlib
import io
import runpy
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
release = runpy.run_path(str(ROOT / "scripts/check_release_inputs.py"))


def test_compose_isolation():
    compose = yaml.safe_load(
        (ROOT / "deploy/compose/docker-compose.yml").read_text(encoding="utf8")
    )
    services = compose["services"]
    for name in ("worker-enclave", "mitmproxy-guard"):
        assert services[name]["runtime"] == "runsc"
        assert services[name]["cap_drop"] == ["ALL"]
        assert all(compose["networks"][n]["internal"] for n in services[name]["networks"])
    assert set(services["worker-enclave"]["networks"]) == {"enclave-net"}
    assert set(services["scam-range"]["networks"]) == {"range-net"}
    assert set(services["mitmproxy-guard"]["networks"]) == {"range-net", "enclave-net"}
    for name in ("api", "worker-core"):
        assert not set(services[name]["volumes"]).intersection(
            services["worker-enclave"]["volumes"]
        )


def test_scanner_outage_keeps_download_quarantined(tmp_path, monkeypatch):
    from trace_worker_enclave import quarantine

    def unavailable(*args, **kwargs):
        raise OSError("scanner unavailable")

    monkeypatch.setattr(quarantine.socket, "create_connection", unavailable)
    result = quarantine.QuarantineScanner(tmp_path).scan_and_quarantine(
        b"synthetic download", filename="sample.txt"
    )
    assert result.status == "quarantined_unscanned"
    assert not result.clamav_scanned
    assert Path(result.quarantine_path).read_bytes() == b"synthetic download"


@pytest.mark.parametrize(
    "member", ["other/model.bin", "model/../model.bin", "/model.bin", "model/link"]
)
def test_unsafe_archive(tmp_path, member):
    path = tmp_path / "model.tar"
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo(member)
        if member.endswith("link"):
            entry.type = tarfile.SYMTYPE
        archive.addfile(entry)
    with pytest.raises(SystemExit, match=member):
        release["check_archive"](path, "model")


def test_approved_synthetic_inventory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for folder in ("weights", "assets/clamav", "models", "wheels", "deploy/compose"):
        Path(folder).mkdir(parents=True)
    manifest = []
    for name in ("Qwen3-14B", "Qwen3-32B", "Qwen2.5-VL-7B-Instruct", "bge-m3"):
        path = Path(f"weights/{name}.tar")
        with tarfile.open(path, "w") as archive:
            entry = tarfile.TarInfo(f"{name}/model.safetensors")
            entry.size = 1
            archive.addfile(entry, io.BytesIO(b"x"))
        manifest.append(
            dict(
                id=name,
                name=name,
                reviewer="fixture",
                license="fixture",
                tokenizer="fixture",
                weight_format="safetensors",
                revision="1" * 40,
                weights_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        )
    Path("models/manifest.yaml").write_text(yaml.safe_dump({"models": manifest}))
    Path("deploy/compose/docker-compose.yml").write_text("image: example:1")
    for asset in (
        "clamav/main.cvd",
        "ca.pem",
        "NotoSansTamil.ttf",
        "ifsc.json",
        "GeoLite2-ASN.mmdb",
        "GeoLite2-City.mmdb",
        "runsc",
    ):
        Path("assets", asset).write_bytes(b"x")
    Path("assets/operator-images.txt").write_text("example:1\n")
    Path("wheels/boto3-1.whl").write_bytes(b"x")
    lock = Path("images.lock")
    lock.write_text("example:1 example@sha256:" + "a" * 64 + "\n")
    files = [p for d in ("assets", "wheels", "weights") for p in Path(d).rglob("*") if p.is_file()]

    def inventory():
        Path("SHA256SUMS").write_text(
            "".join(
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.as_posix()}\n"
                for p in [*files, lock]
            )
        )

    inventory()
    release["check"](tmp_path, [])
    lock.write_text("example:1 other@sha256:" + "a" * 64 + "\n")
    inventory()
    with pytest.raises(SystemExit, match="Repository mismatch"):
        release["check"](tmp_path, [])
    path.write_bytes(b"changed")
    with pytest.raises(SystemExit, match="Bad model"):
        release["check"](tmp_path, [])


@pytest.mark.asyncio
async def test_missing_signers_fail_before_connect(monkeypatch):
    from trace_worker_enclave.worker import run_enclave_worker

    monkeypatch.delenv("TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX", raising=False)
    with pytest.raises(RuntimeError, match="pinned"):
        await run_enclave_worker()
