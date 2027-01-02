"""Exercise Object Lock only in a designated, disposable acceptance bucket."""

import argparse
import hashlib
import json
import os
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from trace_evidence.rgw import LockedBucket, compliant_default

from trace_evidence import WORMStore


def verify_lock(bucket: LockedBucket, store: WORMStore) -> dict[str, Any]:
    """Use two new versions of one test key to distinguish retention from IAM."""
    if not bucket.bucket.endswith("-acceptance"):
        raise ValueError("Use a dedicated *-acceptance bucket")
    config = bucket.client.get_object_lock_configuration(Bucket=bucket.bucket)
    lock = config["ObjectLockConfiguration"]
    if not compliant_default(lock, bucket.minimum):
        raise RuntimeError("Object Lock default does not meet the retention minimum")
    if bucket.client.get_bucket_versioning(Bucket=bucket.bucket).get("Status") != "Enabled":
        raise RuntimeError("Bucket versioning is not enabled")

    data = secrets.token_bytes(64)
    stored = store.write_bytes(
        data,
        namespace="drill/" + secrets.token_hex(12),
        retention_days=bucket.minimum,
        legal_hold=True,
    )
    target = bucket.version_target(stored.storage_uri)
    status = bucket.client.get_object_retention(**target)["Retention"]
    now = datetime.now(UTC)
    if status["Mode"] != "COMPLIANCE" or status["RetainUntilDate"] <= now:
        raise RuntimeError("No active compliance retention")
    if bucket.client.get_object_legal_hold(**target)["LegalHold"]["Status"] != "ON":
        raise RuntimeError("Legal hold was not persisted")

    # A short-lived, explicitly retained control on the same object key is safe to
    # remove after expiry. Successful removal proves the same principal can delete
    # a specific version under the same bucket/key authorization policy.
    control_data = secrets.token_bytes(64)
    control_until = (datetime.now(UTC) + timedelta(seconds=15)).replace(microsecond=0)
    control = bucket.client.put_object(
        Bucket=target["Bucket"],
        Key=target["Key"],
        Body=control_data,
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=control_until,
        ObjectLockLegalHoldStatus="ON",
        ChecksumAlgorithm="SHA256",
    )
    control_id = control.get("VersionId")
    if not control_id or control_id in ("null", target["VersionId"]):
        raise RuntimeError("Control did not create an independent version")
    control_target = {**target, "VersionId": control_id}
    control_uri = f"s3://{target['Bucket']}/{target['Key']}?versionId={quote(control_id, safe='')}"
    control_sha256 = hashlib.sha256(control_data).hexdigest()
    if bucket.read(control_uri, control_sha256) != control_data:
        raise RuntimeError("Control version read failed")
    if store.read_verified(stored.storage_uri, stored.sha256) != data:
        raise RuntimeError("Earlier version changed after overwrite")

    control_retention = bucket.client.get_object_retention(**control_target)["Retention"]
    if control_retention["Mode"] != "COMPLIANCE" or control_retention[
        "RetainUntilDate"
    ] > control_until + timedelta(seconds=1):
        raise RuntimeError("Control retention cannot expire in this drill")
    remaining = (control_retention["RetainUntilDate"] - datetime.now(UTC)).total_seconds()
    if remaining > 20:
        raise RuntimeError("Control requires an excessive wait")
    time.sleep(max(0, remaining) + 1)
    # An expired control isolates legal hold from time-based retention.
    if bucket.client.get_object_legal_hold(**control_target)["LegalHold"]["Status"] != "ON":
        raise RuntimeError("Expired control lost its legal hold")
    try:
        bucket.client.delete_object(**control_target)
    except bucket.client.exceptions.ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
            raise
    else:
        raise RuntimeError("Held control was deleted after retention expiry")
    if bucket.read(control_uri, control_sha256) != control_data:
        raise RuntimeError("Held control no longer readable")
    bucket.client.put_object_legal_hold(**control_target, LegalHold={"Status": "OFF"})
    if bucket.client.get_object_legal_hold(**control_target)["LegalHold"]["Status"] != "OFF":
        raise RuntimeError("Control hold not released")
    bucket.client.delete_object(**control_target)
    try:
        bucket.client.head_object(**control_target)
    except bucket.client.exceptions.ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
    else:
        raise RuntimeError("Expired control still exists after version deletion")

    # Removing the legal hold while compliance retention stays active proves
    # specifically that the remaining restriction is compliance retention.
    store.set_legal_hold(stored.storage_uri, legal_hold=False, retention_days=bucket.minimum)
    final = bucket.client.get_object_retention(**target)["Retention"]
    if final["Mode"] != "COMPLIANCE" or final["RetainUntilDate"] < status["RetainUntilDate"]:
        raise RuntimeError("Compliance retention weakened during hold transition")
    try:
        bucket.client.delete_object(**target)
    except bucket.client.exceptions.ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
            raise
    else:
        raise RuntimeError("Retained version deletion unexpectedly succeeded")
    if store.read_verified(stored.storage_uri, stored.sha256) != data:
        raise RuntimeError("Retained evidence became unreadable")
    return {
        "sha256": stored.sha256,
        "retention_until": final["RetainUntilDate"].isoformat(),
        "version_delete_control": True,
        "expired_held_version_delete_denied": True,
        "retained_version_delete_denied": True,
        "historical_version_read_verified": True,
        "legal_hold_transition_verified": True,
    }


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--policy-only",
        action="store_true",
        help="Read the retention and versioning policy without writing objects",
    )
    args = parser.parse_args(argv)
    if not os.environ["TRACE_RGW_BUCKET"].endswith("-acceptance"):
        raise SystemExit("Use a dedicated *-acceptance bucket")
    if os.getenv("TRACE_EVIDENCE_BACKEND") != "rgw":
        raise SystemExit("TRACE_EVIDENCE_BACKEND must be rgw")
    bucket = LockedBucket()
    if args.policy_only:
        bucket.verify_policy()
        print(
            json.dumps(
                {"versioning": True, "compliance_default": True, "minimum_days": bucket.minimum},
                sort_keys=True,
            )
        )
        return
    print(json.dumps(verify_lock(bucket, WORMStore()), sort_keys=True))


if __name__ == "__main__":
    main()
