"""Exercise Object Lock only in a designated, disposable acceptance bucket."""

import os
import secrets
from datetime import UTC, datetime

from trace_evidence.rgw import LockedBucket

from trace_evidence import WORMStore


def main() -> None:
    if not os.environ["TRACE_RGW_BUCKET"].endswith("-acceptance"):
        raise SystemExit("Use a dedicated *-acceptance bucket")
    if os.getenv("TRACE_EVIDENCE_BACKEND") != "rgw":
        raise SystemExit("TRACE_EVIDENCE_BACKEND must be rgw")
    store = WORMStore()
    data = secrets.token_bytes(64)
    stored = store.write_bytes(data, namespace="drill", legal_hold=True)
    if store.read_verified(stored.storage_uri, stored.sha256) != data:
        raise RuntimeError("Version read failed")
    bucket = LockedBucket()
    target = bucket.version_target(stored.storage_uri)
    status = bucket.client.get_object_retention(**target)["Retention"]
    if status["Mode"] != "COMPLIANCE" or status["RetainUntilDate"] <= datetime.now(UTC):
        raise RuntimeError("No active compliance retention")
    store.set_legal_hold(stored.storage_uri, legal_hold=False)
    try:
        bucket.client.delete_object(**target)
    except bucket.client.exceptions.ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
            raise
    else:
        raise RuntimeError("Version deletion unexpectedly succeeded")
    store.read_verified(stored.storage_uri, stored.sha256)
    print("Verified retention, legal hold, digest and denied version deletion", stored.sha256)


if __name__ == "__main__":
    main()
