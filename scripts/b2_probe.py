"""Synthetic-only S3 assertions inside the isolated B2 client."""

import hashlib
import json
import os
import re
import secrets
import sys
import time
from datetime import UTC, datetime, timedelta

from trace_evidence.rgw import LockedBucket, compliant_default
from verify_rgw_lock import verify_lock

from trace_evidence import WORMStore


class SyncPending(RuntimeError):
    """A replica must converge before the source may be shut down."""


def policy(bucket):
    client = bucket.client
    config = client.get_object_lock_configuration(Bucket=bucket.bucket)["ObjectLockConfiguration"]
    if (
        config.get("ObjectLockEnabled") != "Enabled"
        or client.get_bucket_versioning(Bucket=bucket.bucket).get("Status") != "Enabled"
    ):
        raise SyncPending("Bucket protection mismatch")
    valid = compliant_default(config, bucket.minimum)
    if not valid:
        raise SyncPending("Bucket default mismatch")
    return valid


def check(bucket, records):
    has_default = policy(bucket)
    client = bucket.client
    targets = [bucket.version_target(r["uri"]) for r in records]
    if (
        len(records) != 2
        or len({t["Key"] for t in targets}) != 1
        or len({t["VersionId"] for t in targets}) != 2
        or len({r["sha256"] for r in records}) != 2
        or {r["hold"] for r in records} != {"ON", "OFF"}
    ):
        raise ValueError("Expected two versions")
    for record in records:
        target = bucket.version_target(record["uri"])
        if not bucket.read(record["uri"], record["sha256"]):
            raise RuntimeError("Empty replica")
        lock = client.get_object_retention(**target)["Retention"]
        hold = client.get_object_legal_hold(**target)["LegalHold"]["Status"]
        if (
            lock["Mode"] != "COMPLIANCE"
            or lock["RetainUntilDate"] < datetime.fromisoformat(record["until"])
            or lock["RetainUntilDate"] <= datetime.now(UTC)
            or hold != record["hold"]
        ):
            raise SyncPending("Replica retention or hold mismatch")
    return has_default


def await_policy(replica):
    # Only the source sets the rule. A local PUT can hide metadata sync defects.
    for _ in range(60):
        try:
            policy(replica)
            return {"protected": True}
        except replica.client.exceptions.ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] not in (403, 404, 503):
                raise
        except SyncPending:
            pass
        time.sleep(2)
    raise RuntimeError("Cannot verify default retention on standby")


def main(stage):
    if not re.fullmatch(r"trace-b4-[0-9a-f]{12}-acceptance", os.environ["TRACE_RGW_BUCKET"]):
        raise ValueError("Disposable B2 lab only")
    os.environ["TRACE_RGW_ENDPOINT"] = "https://standby:8443"
    replica = LockedBucket()
    if stage == "sync-policy":
        return await_policy(replica)
    if stage == "recover":
        result = json.load(sys.stdin)
        records = result.pop("records")
        replica.verify_policy()
        result["standby_default_after"] = check(replica, records)
        try:
            replica.read(records[0]["uri"], records[1]["sha256"])
        except ValueError as exc:
            if str(exc) != "Evidence digest mismatch":
                raise
        else:
            raise RuntimeError("Cross-version digest mismatch was accepted")
        result.update(
            replica_digests=[r["sha256"] for r in records],
            cross_version_digest_rejected=True,
            original_version_ids_preserved=True,
        )
        result.update(recovered_versions=len(records), source_offline=True, standby_restarted=True)
        return result
    if stage not in ("replicate", "bootstrap"):
        raise ValueError("Unexpected stage")
    os.environ["TRACE_RGW_ENDPOINT"] = "https://rgw:8443"
    source = LockedBucket()
    client = source.client
    if stage == "bootstrap":
        client.create_bucket(Bucket=source.bucket, ObjectLockEnabledForBucket=True)
        client.put_object_lock_configuration(
            Bucket=source.bucket,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
            },
        )
        return {"created": True}
    source.verify_policy()
    replica.verify_policy()
    result = verify_lock(source, WORMStore())
    result["both_policies_after_transition"] = True
    # No retention headers here: prove the bucket policy itself is enforced.
    control_key = "default/" + secrets.token_hex(12)
    before = datetime.now(UTC).replace(microsecond=0)
    control = client.put_object(Bucket=source.bucket, Key=control_key, Body=secrets.token_bytes(64))
    target = {"Bucket": source.bucket, "Key": control_key, "VersionId": control["VersionId"]}
    default = client.get_object_retention(**target)["Retention"]
    if default["Mode"] != "COMPLIANCE" or default["RetainUntilDate"] < before + timedelta(
        days=source.minimum
    ):
        raise RuntimeError("Default retention was not applied")
    result["bucket_default_verified"] = True
    records = []
    key = "b2/" + secrets.token_hex(12)
    start = time.monotonic()
    for held in (True, False):
        data = secrets.token_bytes(512)
        uri = source.put(key, data, 2 if held else 1, held)
        lock = client.get_object_retention(**source.version_target(uri))["Retention"]
        records.append(
            dict(
                uri=uri,
                sha256=hashlib.sha256(data).hexdigest(),
                until=lock["RetainUntilDate"].isoformat(),
                hold="ON" if held else "OFF",
            )
        )
    check(source, records)
    last = None
    for _ in range(90):
        try:
            result["standby_default_before"] = check(replica, records)
            break
        except replica.client.exceptions.ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] not in (403, 404, 503):
                raise
            last = exc.response["Error"]["Code"]
        except SyncPending as exc:
            last = str(exc)
        time.sleep(2)
    else:
        raise RuntimeError(f"Standby did not replicate in time: {last}")
    result.update(records=records, replication_observed_seconds=round(time.monotonic() - start, 2))
    return result


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1])))
