"""Fail-closed configuration checks that require no network connections."""

import pytest

from trace_evidence import WORMStore


def test_no_local_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "s33")
    with pytest.raises(ValueError, match="Unknown evidence backend"):
        WORMStore()


def test_rgw_requires_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "rgw")
    monkeypatch.setenv("TRACE_RGW_ENDPOINT", "http://rgw.invalid")
    with pytest.raises(ValueError, match="HTTPS"):
        WORMStore()


def test_rgw_requires_locked_retention(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "rgw")
    monkeypatch.setenv("TRACE_RGW_ENDPOINT", "https://rgw.invalid")
    monkeypatch.setenv("TRACE_RGW_BUCKET", "tests")
    monkeypatch.setenv("TRACE_RETENTION_DAYS", "0")
    with pytest.raises(ValueError, match="Positive retention"):
        WORMStore()
