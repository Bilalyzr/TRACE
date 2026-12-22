"""Version-addressed Ceph RGW Object Lock storage."""

import hashlib
import os
from datetime import UTC, datetime, timedelta
from importlib import import_module
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit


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

    def version_target(self, uri: str) -> dict[str, str]:
        parsed = urlsplit(uri)
        version = parse_qs(parsed.query).get("versionId", [])
        if (
            parsed.scheme != "s3"
            or parsed.netloc != self.bucket
            or len(version) != 1
            or version[0] == "null"
            or not parsed.path.strip("/")
        ):
            raise ValueError("A version in the configured evidence bucket is required")
        return {"Bucket": self.bucket, "Key": parsed.path.lstrip("/"), "VersionId": version[0]}

    def put(self, key: str, data: bytes, days: int, hold: bool) -> str:
        until = (datetime.now(UTC) + timedelta(days=max(days, self.minimum))).replace(microsecond=0)
        result = self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=until,
            ObjectLockLegalHoldStatus="ON" if hold else "OFF",
            ChecksumAlgorithm="SHA256",
        )
        uri = f"s3://{self.bucket}/{key}?versionId={quote(result['VersionId'], safe='')}"
        target = self.version_target(uri)
        status = self.client.head_object(**target)
        if (
            status.get("ObjectLockMode") != "COMPLIANCE"
            or status["ObjectLockRetainUntilDate"] < until
            or (hold and status.get("ObjectLockLegalHoldStatus") != "ON")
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

    def hold(self, uri: str, enabled: bool, days: int) -> dict[str, Any]:
        target = self.version_target(uri)
        current = self.client.get_object_retention(**target)["Retention"]
        until = max(
            current["RetainUntilDate"], datetime.now(UTC) + timedelta(days=max(days, self.minimum))
        )
        if until > current["RetainUntilDate"]:
            self.client.put_object_retention(
                **target, Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until}
            )
        flag = "ON" if enabled else "OFF"
        self.client.put_object_legal_hold(**target, LegalHold={"Status": flag})
        if self.client.get_object_legal_hold(**target)["LegalHold"]["Status"] != flag:
            raise OSError("Legal hold verification failed")
        return {"legal_hold": enabled, "retention_until": until.isoformat()}
