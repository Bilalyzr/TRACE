"""Version-addressed Ceph RGW Object Lock storage."""

import hashlib
import os
from datetime import UTC, datetime, timedelta
from importlib import import_module
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit


def compliant_default(config: dict[str, Any], minimum_days: int) -> bool:
    """Conservatively compare an S3 day or year rule with the site minimum."""
    rule = (config.get("Rule") or {}).get("DefaultRetention") or {}
    if config.get("ObjectLockEnabled") != "Enabled" or rule.get("Mode") != "COMPLIANCE":
        return False
    if ("Days" in rule) == ("Years" in rule):
        return False
    value = rule.get("Days", rule.get("Years"))
    return type(value) is int and value * (365 if "Years" in rule else 1) >= minimum_days > 0


class LockedBucket:
    def __init__(self) -> None:
        endpoint = os.environ["TRACE_RGW_ENDPOINT"]
        if urlsplit(endpoint).scheme != "https":
            raise ValueError("RGW requires HTTPS")
        self.bucket = os.environ["TRACE_RGW_BUCKET"]
        self.minimum = int(os.environ["TRACE_RETENTION_DAYS"])
        if self.minimum < 1:
            raise ValueError("Positive retention required")
        config = import_module("botocore.config").Config(
            signature_version="s3v4", s3={"addressing_style": "path"}
        )
        self.client = import_module("boto3").client(
            "s3",
            endpoint_url=endpoint,
            config=config,
            region_name=os.getenv("AWS_REGION", "us-east-1"),
        )

    def verify_policy(self) -> None:
        config = self.client.get_object_lock_configuration(Bucket=self.bucket)
        if not compliant_default(config["ObjectLockConfiguration"], self.minimum):
            raise RuntimeError("Compliance retention below the required minimum")
        if self.client.get_bucket_versioning(Bucket=self.bucket).get("Status") != "Enabled":
            raise RuntimeError("Evidence bucket versioning required")

    def version_target(self, uri: str) -> dict[str, str]:
        parsed = urlsplit(uri)
        query = parse_qs(parsed.query, keep_blank_values=True)
        version = query.get("versionId", [])
        if (
            parsed.scheme != "s3"
            or parsed.netloc != self.bucket
            or len(version) != 1
            or set(query) != {"versionId"}
            or not version[0].strip()
            or version[0] == "null"
            or parsed.fragment
            or not parsed.path.strip("/")
        ):
            raise ValueError("A version in the configured evidence bucket is required")
        return {"Bucket": self.bucket, "Key": parsed.path.lstrip("/"), "VersionId": version[0]}

    def put(self, key: str, data: bytes, days: int, hold: bool) -> str:
        until = self._deadline(days)
        result = self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=until,
            ObjectLockLegalHoldStatus="ON" if hold else "OFF",
            ChecksumAlgorithm="SHA256",
        )
        if not result.get("VersionId"):
            raise OSError("Missing RGW version ID")
        uri = f"s3://{self.bucket}/{key}?versionId={quote(result['VersionId'], safe='')}"
        target = self.version_target(uri)
        status = self.client.head_object(**target)
        if (
            status.get("ObjectLockMode") != "COMPLIANCE"
            or status["ObjectLockRetainUntilDate"] < until
            or status.get("ObjectLockLegalHoldStatus") != ("ON" if hold else "OFF")
        ):
            raise OSError("RGW retention verification failed")
        return uri

    def read(self, uri: str, expected: str) -> bytes:
        response = self.client.get_object(**self.version_target(uri))
        with response["Body"] as body:
            data: bytes = body.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Evidence digest mismatch")
        return data

    def _deadline(self, days: int) -> datetime:
        # S3 transmits whole seconds. Round up so the minimum is never shortened.
        return (datetime.now(UTC) + timedelta(days=max(days, self.minimum), seconds=1)).replace(
            microsecond=0
        )

    def hold(self, uri: str, enabled: bool, days: int) -> dict[str, Any]:
        target = self.version_target(uri)
        current = self.client.get_object_retention(**target)["Retention"]
        if current.get("Mode") != "COMPLIANCE":
            raise OSError("Missing compliance retention")
        until = max(current["RetainUntilDate"], self._deadline(days))
        if until > current["RetainUntilDate"]:
            self.client.put_object_retention(
                **target, Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until}
            )
        confirmed = self.client.get_object_retention(**target)["Retention"]
        if confirmed.get("Mode") != "COMPLIANCE" or confirmed["RetainUntilDate"] < until:
            raise OSError("Retention extension not verified")
        flag = "ON" if enabled else "OFF"
        self.client.put_object_legal_hold(**target, LegalHold={"Status": flag})
        if self.client.get_object_legal_hold(**target)["LegalHold"]["Status"] != flag:
            raise OSError("Legal hold verification failed")
        return {"legal_hold": enabled, "retention_until": confirmed["RetainUntilDate"].isoformat()}
