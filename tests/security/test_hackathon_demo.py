"""Synthetic checks for the Windows demo helper. No local accounts or Docker needed."""

import json
from pathlib import Path

import pytest


@pytest.fixture
def helper(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import demo_logins

    return demo_logins


def test_totp_windows(helper):
    # RFC 6238 SHA-1 vector, truncated to the realm's six digits.
    seed = "12345678901234567890"
    assert helper.code(seed, 30) == helper.code(seed, 59) == "287082"
    assert helper.code(seed, 60) != helper.code(seed, 59)
    assert helper.code(seed, 1111111109) == "081804"


def test_private_helper_uses_role_and_credential_type(helper, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    folder = tmp_path / "AppData/Local/TRACE-Hackathon"
    folder.mkdir(parents=True)
    user = {
        "username": "b7-analyst_north",
        "credentials": [
            {"type": "otp", "secretData": json.dumps({"value": "dummy-seed"})},
            {"type": "password", "value": "dummy-pass"},
        ],
    }
    (folder / "identity.json").write_text(json.dumps({"users": [user]}))
    assert helper.persistent_accounts() == {"analyst_north": ("dummy-pass", "dummy-seed")}


def test_no_fallback_to_disposable_identity(helper, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    with pytest.raises(FileNotFoundError):
        helper.persistent_accounts()
