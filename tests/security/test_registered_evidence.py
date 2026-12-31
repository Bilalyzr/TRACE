"""Release evidence may contain digests and fixed metadata only."""

import hashlib
import json
from pathlib import Path

import pytest


@pytest.fixture()
def evidence(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import registered_lab

    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    fields = "original_manifest peer_manifest replacement_manifest docx pdf provenance"
    values = {field: digest(field) for field in fields.split()}
    path = tmp_path / "fixture.json"
    monkeypatch.setattr(registered_lab, "docker", lambda *args: "sha256:" + digest(args[-1]))
    return registered_lab.release_record, path, values


@pytest.mark.parametrize("case", ["extra", "missing", "raw", "duplicate", "wrong-image"])
def test_reject_invalid_evidence(evidence, case):
    record, path, values = evidence
    services = ["api", "enclave", "api"]
    if case == "extra":
        values["request"] = "private-marker@example.invalid"
    elif case == "missing":
        del values["peer_manifest"]
    elif case == "raw":
        values["pdf"] = "private-marker@example.invalid"
    elif case == "duplicate":
        values["peer_manifest"] = values["original_manifest"]
    else:
        services[0] = "other"
    path.write_text(json.dumps(values))
    with pytest.raises(ValueError):
        record(path, services)


def test_only_digests_and_fixed_metadata(evidence):
    record, path, values = evidence
    path.write_text(json.dumps(values))
    result = record(path, ["api", "enclave", "api"])
    assert result["sha256"] == values
    assert set(result) == {
        "status",
        "scope",
        "completed_utc",
        "base_revision",
        "spec_sha256",
        "api_and_core",
        "enclave",
        "sha256",
        "checks",
    }
