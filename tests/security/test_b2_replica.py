"""Fault controls for the synthetic two-zone probe. No network calls."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from trace_evidence.rgw import LockedBucket


@pytest.fixture
def replica(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import b2_probe

    bucket = LockedBucket.__new__(LockedBucket)
    bucket.bucket = "synthetic-acceptance"
    bucket.minimum = 1
    bucket.client = client = Mock()
    client.exceptions.ClientError = ClientError
    client.get_bucket_versioning.return_value = {"Status": "Enabled"}
    client.get_object_lock_configuration.return_value = {
        "ObjectLockConfiguration": {
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
        }
    }
    until = datetime.now(UTC) + timedelta(days=2)
    client.get_object_retention.return_value = {
        "Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": until}
    }
    client.get_object_legal_hold.side_effect = lambda **kw: {
        "LegalHold": {"Status": kw["VersionId"]}
    }
    monkeypatch.setattr(bucket, "read", lambda *_: b"test")
    records = [
        dict(
            uri=f"s3://synthetic-acceptance/a?versionId={flag}",
            sha256=str(i) * 64,
            hold=flag,
            until=until.isoformat(),
        )
        for i, flag in enumerate(("ON", "OFF"))
    ]
    return b2_probe, bucket, records


@pytest.mark.parametrize("fault", ["missing_rule", "versioning", "shorter", "lost_hold", "mode"])
def test_replica_cannot_pass_with_partial_metadata(replica, fault):
    probe, bucket, records = replica
    probe.check(bucket, records)
    client = bucket.client
    if fault == "missing_rule":
        del client.get_object_lock_configuration.return_value["ObjectLockConfiguration"]["Rule"]
    elif fault == "versioning":
        client.get_bucket_versioning.return_value = {"Status": "Suspended"}
    elif fault == "shorter":
        client.get_object_retention.return_value["Retention"]["RetainUntilDate"] -= timedelta(
            days=1
        )
    elif fault == "mode":
        client.get_object_retention.return_value["Retention"]["Mode"] = "GOVERNANCE"
    else:
        client.get_object_legal_hold.side_effect = None
        client.get_object_legal_hold.return_value = {"LegalHold": {"Status": "OFF"}}
    with pytest.raises(probe.SyncPending):
        probe.check(bucket, records)


@pytest.mark.parametrize("field", ["uri", "hold", "sha256"])
def test_distinct_versions_required(replica, field):
    probe, bucket, records = replica
    records[1][field] = records[0][field]
    with pytest.raises(ValueError):
        probe.check(bucket, records)


def test_replica_waits_for_native_default_without_local_write(replica, monkeypatch):
    probe, bucket, _ = replica
    monkeypatch.setattr(probe.time, "sleep", lambda _: None)
    client = bucket.client
    config = client.get_object_lock_configuration.return_value
    client.get_object_lock_configuration.side_effect = [
        {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}},
        config,
    ]
    assert probe.await_policy(bucket) == {"protected": True}
    assert client.get_object_lock_configuration.call_count == 2
    client.put_object_lock_configuration.assert_not_called()


def test_missing_replicated_default_blocks_transition(replica, monkeypatch):
    probe, bucket, _ = replica
    monkeypatch.setattr(probe.time, "sleep", lambda _: None)
    client = bucket.client
    del client.get_object_lock_configuration.return_value["ObjectLockConfiguration"]["Rule"]
    with pytest.raises(RuntimeError, match="default retention"):
        probe.await_policy(bucket)
    client.put_object_lock_configuration.assert_not_called()


def test_existing_longer_replica_policy_is_not_replaced(replica):
    probe, bucket, _ = replica
    client = bucket.client
    config = client.get_object_lock_configuration.return_value["ObjectLockConfiguration"]
    config["Rule"]["DefaultRetention"]["Days"] = 30
    assert probe.await_policy(bucket) == {"protected": True}
    client.put_object_lock_configuration.assert_not_called()
