"""Regression tests for the B4 recovery manifest and the IAM deletion control."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from scripts import verify_rgw_lock
from scripts.render_recovery_cluster import recovery_manifest
from trace_evidence.worm import StoredEvidence


def source():
    return {
        "apiVersion": "postgres-operator.crunchydata.com/v1beta1",
        "kind": "PostgresCluster",
        "metadata": {"name": "trace-db", "namespace": "trace-core"},
        "spec": {
            "postgresVersion": 16,
            "instances": [
                {
                    "name": "data",
                    "replicas": 3,
                    "affinity": {
                        "podAntiAffinity": {
                            "requiredDuringSchedulingIgnoredDuringExecution": [
                                {
                                    "labelSelector": {
                                        "matchLabels": {
                                            "postgres-operator.crunchydata.com/cluster": "trace-db"
                                        }
                                    }
                                }
                            ]
                        }
                    },
                }
            ],
            "backups": {
                "pgbackrest": {
                    "global": {"repo1-path": "/trace/pg16", "repo1-s3-uri-style": "path"},
                    "configuration": [{"secret": {"name": "source"}}],
                    "repos": [
                        {
                            "name": "repo1",
                            "schedules": {"full": "0 1 * * 0"},
                            "s3": {
                                "bucket": "trace-wal",
                                "endpoint": "rgw.example.test",
                                "region": "us-east-1",
                            },
                        }
                    ],
                }
            },
        },
    }


def arguments():
    return {
        "name": "trace-db-recovery",
        "namespace": "trace-recovery",
        "target": "2024-01-01T09:00:00Z",
        "backup_prefix": "/trace/recovery/one",
        "read_secret": "source-reader",
        "write_secret": "destination-writer",
    }


def test_recovery_manifest_has_distinct_repository_and_placement():
    original = source()
    recovered = recovery_manifest(original, **arguments())
    read = recovered["spec"]["dataSource"]["pgbackrest"]
    write = recovered["spec"]["backups"]["pgbackrest"]
    assert read["global"]["repo1-path"] == "/trace/pg16"
    assert write["global"]["repo1-path"] == "/trace/recovery/one"
    assert read["configuration"] == [{"secret": {"name": "source-reader"}}]
    assert write["configuration"] == [{"secret": {"name": "destination-writer"}}]
    assert "schedules" not in read["repo"]
    assert read["options"] == ["--type=time", "--target=2024-01-01 09:00:00+00:00"]
    assert original == source()
    labels = recovered["spec"]["instances"][0]["affinity"]["podAntiAffinity"][
        "requiredDuringSchedulingIgnoredDuringExecution"
    ][0]["labelSelector"]["matchLabels"]
    assert labels["postgres-operator.crunchydata.com/cluster"] == "trace-db-recovery"


@pytest.mark.parametrize(
    "change",
    [
        {"name": "trace-db"},
        {"backup_prefix": "/trace/pg16"},
        {"backup_prefix": "/trace/pg16/child"},
        {"backup_prefix": "/trace"},
        {"target": "2024-01-01T09:00:00"},
        {"read_secret": "destination-writer"},
    ],
)
def test_recovery_manifest_rejects_unsafe_target(change):
    with pytest.raises(ValueError):
        recovery_manifest(source(), **(arguments() | change))


def lock_fixture(monkeypatch):
    bucket = MagicMock()
    bucket.bucket = "b4-acceptance"
    bucket.minimum = 1
    bucket.client.exceptions.ClientError = ClientError
    bucket.client.get_object_lock_configuration.return_value = {
        "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}
    }
    bucket.client.get_bucket_versioning.return_value = {"Status": "Enabled"}
    original, control = b"a" * 64, b"b" * 64
    values = iter((original, control))
    monkeypatch.setattr(verify_rgw_lock.secrets, "token_bytes", lambda _: next(values))
    monkeypatch.setattr(verify_rgw_lock.secrets, "token_hex", lambda _: "fixture")
    monkeypatch.setattr(verify_rgw_lock.time, "sleep", lambda _: None)
    stored = StoredEvidence("a" * 64, "s3://b4-acceptance/key?versionId=old", "key", 64, True)
    store = MagicMock()
    store.write_bytes.return_value = stored
    store.read_verified.return_value = original
    bucket.version_target.return_value = {"Bucket": bucket.bucket, "Key": "key", "VersionId": "old"}
    bucket.client.get_object_legal_hold.return_value = {"LegalHold": {"Status": "ON"}}
    bucket.client.put_object.return_value = {"VersionId": "new"}
    bucket.read.return_value = control
    expiry = datetime.now(UTC) + timedelta(days=1)

    def retention(**kwargs):
        date = (
            expiry
            if kwargs["VersionId"] == "old"
            else bucket.client.put_object.call_args.kwargs["ObjectLockRetainUntilDate"]
        )
        return {"Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": date}}

    bucket.client.get_object_retention.side_effect = retention
    deny = ClientError(
        {"Error": {"Code": "AccessDenied"}, "ResponseMetadata": {"HTTPStatusCode": 403}},
        "DeleteObject",
    )
    missing = ClientError(
        {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject"
    )
    bucket.client.head_object.side_effect = missing
    return bucket, store, deny


def test_iam_denial_cannot_be_mistaken_for_retention(monkeypatch):
    bucket, store, deny = lock_fixture(monkeypatch)
    bucket.client.delete_object.side_effect = deny
    with pytest.raises(ClientError):
        verify_rgw_lock.verify_lock(bucket, store)
    assert bucket.client.delete_object.call_count == 1
    assert bucket.client.delete_object.call_args.kwargs["VersionId"] == "new"
    store.set_legal_hold.assert_not_called()


def test_lock_probe_rejects_operational_bucket_before_any_calls(monkeypatch):
    bucket, store, _ = lock_fixture(monkeypatch)
    bucket.bucket = "trace-evidence"
    with pytest.raises(ValueError, match="acceptance"):
        verify_rgw_lock.verify_lock(bucket, store)
    assert not bucket.client.mock_calls
    store.write_bytes.assert_not_called()


def test_same_key_expired_control_succeeds_before_locked_delete_is_denied(monkeypatch):
    bucket, store, deny = lock_fixture(monkeypatch)
    bucket.client.delete_object.side_effect = [{}, deny]
    result = verify_rgw_lock.verify_lock(bucket, store)
    assert result["historical_version_read_verified"]
    assert result["version_delete_control"]
    assert [call.kwargs["VersionId"] for call in bucket.client.delete_object.call_args_list] == [
        "new",
        "old",
    ]
