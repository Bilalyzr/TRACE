"""Fail-closed configuration checks that require no network connections."""

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from trace_evidence.rgw import LockedBucket

from trace_evidence import WORMStore


@pytest.fixture
def bucket():
    instance = LockedBucket.__new__(LockedBucket)
    instance.bucket = "test-acceptance"
    instance.minimum = 3
    instance.client = Mock()
    return instance


URI = "s3://test-acceptance/record?versionId=one"


@pytest.mark.parametrize(
    "period,valid",
    [
        ({"Days": 3}, True),
        ({"Years": 1}, True),
        ({"Days": 2}, False),
        ({}, False),
        ({"Days": 3, "Years": 1}, False),
        ({"Days": "3"}, False),
    ],
)
def test_startup_verifies_minimum_and_versioning(bucket, period, valid):
    bucket.client.get_object_lock_configuration.return_value = {
        "ObjectLockConfiguration": {
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", **period}},
        }
    }
    bucket.client.get_bucket_versioning.return_value = {"Status": "Enabled"}
    if valid:
        bucket.verify_policy()
        bucket.client.get_bucket_versioning.return_value = {"Status": "Suspended"}
        with pytest.raises(RuntimeError, match="versioning"):
            bucket.verify_policy()
    else:
        with pytest.raises(RuntimeError, match="minimum"):
            bucket.verify_policy()


@pytest.mark.parametrize("suffix", ["&versionId=", "&versionId=two", "&other=1", "#fragment"])
def test_ambiguous_version_rejected(bucket, suffix):
    with pytest.raises(ValueError):
        bucket.version_target(URI + suffix)


def test_hold_extension_verified_before_release(bucket):
    now = datetime.now(UTC)
    initial = {"Mode": "COMPLIANCE", "RetainUntilDate": now + timedelta(days=1)}
    bucket.client.get_object_retention.return_value = {"Retention": initial}
    with pytest.raises(OSError, match="extension"):
        bucket.hold(URI, False, 1)
    request = bucket.client.put_object_retention.call_args.kwargs
    assert request["Retention"]["RetainUntilDate"] >= now + timedelta(days=3)
    assert request["VersionId"] == "one"
    bucket.client.put_object_legal_hold.assert_not_called()


def test_no_shortening_longer_policy(bucket):
    until = datetime.now(UTC) + timedelta(days=30)
    bucket.client.get_object_retention.return_value = {
        "Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": until}
    }
    bucket.client.get_object_legal_hold.return_value = {"LegalHold": {"Status": "OFF"}}
    assert bucket.hold(URI, False, 1)["retention_until"] == until.isoformat()
    bucket.client.put_object_retention.assert_not_called()


def test_governance_does_not_authorize_hold_release(bucket):
    bucket.client.get_object_retention.return_value = {"Retention": {"Mode": "GOVERNANCE"}}
    with pytest.raises(OSError, match="compliance"):
        bucket.hold(URI, False, 1)
    bucket.client.put_object_legal_hold.assert_not_called()


def test_missing_version_fails_closed(bucket):
    bucket.client.put_object.return_value = {}
    with pytest.raises(OSError, match="version"):
        bucket.put("record", b"synthetic", 1, False)


def test_hold_mismatch_on_write(bucket):
    bucket.client.put_object.return_value = {"VersionId": "one"}
    bucket.client.head_object.return_value = {
        "ObjectLockMode": "COMPLIANCE",
        "ObjectLockLegalHoldStatus": "OFF",
        "ObjectLockRetainUntilDate": datetime.now(UTC) + timedelta(days=6),
    }
    with pytest.raises(OSError, match="verification"):
        bucket.put("record", b"synthetic", 1, True)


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
