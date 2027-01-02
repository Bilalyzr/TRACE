"""Run the real RGW Object Lock probe in a disposable single-host Ceph protocol lab."""

import ipaddress
import json
import os
import secrets
import sys
import tempfile
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from b4_recovery_drill import ROOT, Lab, docker, wait
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from trace_evidence.rgw import LockedBucket
from verify_rgw_lock import verify_lock

from trace_evidence import WORMStore

IMAGE = "quay.io/ceph/ceph:v19.2.3"


def certificate(folder: Path, *, days=1, extra_dns=()) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trace-b4-rgw")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("rgw"),
                    *(x509.DNSName(name) for name in extra_dns),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    path = folder / "ca.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "server.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return path


def run():
    with ExitStack() as stack:
        lab = Lab(stack)
        result, _, _, _ = provision(lab, stack)
        result["environment"] = (
            "Ceph Squid 19.2.3, single-host memstore OSD, authenticated HTTPS RGW"
        )
        return result


def provision(lab, stack, *, durable=None):
    """Start a disposable locked bucket and keep it alive until stack exit."""
    folder = durable or Path(stack.enter_context(tempfile.TemporaryDirectory()))
    folder.mkdir(exist_ok=True)
    ca = certificate(folder, days=365 if durable else 1)
    init = ROOT / "scripts/b4-rgw-init.sh"
    if durable:
        # Freeze the script so editing the checkout cannot change a running shell's input.
        snapshot = folder / "init.sh"
        snapshot.write_bytes(init.read_bytes())
        init = snapshot
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        os.environ.pop(name, None)
    os.environ.update(
        B4_CEPH_FSID=str(uuid4()),
        B4_OSD_FSID=str(uuid4()),
        AWS_ACCESS_KEY_ID="B4" + secrets.token_hex(9),
        AWS_SECRET_ACCESS_KEY=secrets.token_hex(20),
        AWS_CA_BUNDLE="/tls/ca.pem",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_REGION="us-east-1",
        TRACE_EVIDENCE_BACKEND="rgw",
        TRACE_RGW_BUCKET=lab.name + "-acceptance",
        TRACE_RETENTION_DAYS="1",
        TRACE_RGW_ENDPOINT="https://rgw:8443",
    )
    rgw = lab.start(
        "rgw",
        IMAGE,
        "/lab/init.sh",
        options=(
            *(
                ["-v", lab.volume("ceph") + ":/var/lib/ceph", "-e", "TRACE_DISK_OSD=1"]
                if durable
                else []
            ),
            "--init",
            "--entrypoint",
            "bash",
            "-e",
            "B4_CEPH_FSID",
            "-e",
            "B4_OSD_FSID",
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            "-v",
            str(folder) + ":/tls:ro",
            "-v",
            str(init) + ":/lab/init.sh:ro",
        ),
    )

    def ready():
        if docker("inspect", "-f", "{{.State.Running}}", rgw) != "true":
            raise ValueError("The disposable RGW container stopped")
        docker(
            "exec",
            rgw,
            "curl",
            "-sS",
            "--max-time",
            "3",
            "--cacert",
            "/tls/ca.pem",
            "https://127.0.0.1:8443",
        )
        return True

    try:
        wait(ready, timeout=360 if durable else 180)
    except (RuntimeError, ValueError) as error:
        raise RuntimeError(docker("logs", "--tail", "30", rgw)) from error
    docker(
        "exec",
        rgw,
        "bash",
        "-ec",
        "radosgw-admin user create --rgw-realm=b4 --rgw-zone=b4 "
        '--uid=b4-probe --display-name="Synthetic B4 probe" '
        '--access-key="$AWS_ACCESS_KEY_ID" --secret="$AWS_SECRET_ACCESS_KEY" >/dev/null',
    )
    keys = (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_CA_BUNDLE",
        "AWS_EC2_METADATA_DISABLED",
        "AWS_REGION",
        "TRACE_RGW_ENDPOINT",
        "TRACE_RGW_BUCKET",
        "TRACE_RETENTION_DAYS",
        "TRACE_EVIDENCE_BACKEND",
    )
    result = json.loads(
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            lab.network,
            *[part for key in keys for part in ("-e", key)],
            "-v",
            str(ca) + ":/tls/ca.pem:ro",
            "-v",
            str(ROOT / "scripts") + ":/workspace/scripts:ro",
            "-v",
            str(ROOT / "libs/trace_evidence/src") + ":/workspace/libs/trace_evidence/src:ro",
            "--entrypoint",
            "python",
            "trace-b4-rgw-client:local",
            "/workspace/scripts/b4_rgw_drill.py",
            "--probe",
        )
    )
    return result, rgw, ca, keys


def probe():
    bucket = LockedBucket()
    if not bucket.bucket.endswith("-acceptance") or os.getenv("TRACE_EVIDENCE_BACKEND") != "rgw":
        raise ValueError("Only an RGW acceptance bucket may be provisioned")
    bucket.client.create_bucket(Bucket=bucket.bucket, ObjectLockEnabledForBucket=True)
    bucket.client.put_object_lock_configuration(
        Bucket=bucket.bucket,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
        },
    )
    return verify_lock(bucket, WORMStore())


if __name__ == "__main__":
    print(json.dumps(probe() if "--probe" in sys.argv else run(), indent=2, sort_keys=True))
