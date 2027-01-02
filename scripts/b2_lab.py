"""Two disposable BlueStore clusters and a read-only Ceph multisite zone."""

import json
import os
import secrets
import tempfile
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from b4_recovery_drill import ROOT, Lab, docker, wait
from b4_rgw_drill import certificate

# Squid 19.2.3 omits obj_lock from RGWBucketInfo multisite JSON.
IMAGE = (
    "quay.io/ceph/ceph:v19.2.7@"
    "sha256:3fc0a79f1c671f0e75be24ba77a4ab32227e5ea080e16dfc0840a1dc6c30bf7e"
)


def ready(cid):
    if docker("inspect", "-f", "{{.State.Running}}", cid) != "true":
        raise ValueError("B2 gateway stopped during bootstrap")
    return docker(
        "exec",
        cid,
        "curl",
        "-sS",
        "--max-time",
        "4",
        "--cacert",
        "/tls/ca.pem",
        "https://127.0.0.1:8443",
    )


def zone(lab, folder, name):
    os.environ.update(B4_CEPH_FSID=str(uuid4()), B4_OSD_FSID=str(uuid4()))
    cid = lab.start(
        "rgw" if name == "b4" else name,
        IMAGE,
        "/lab/init.sh",
        options=[
            "--init",
            "--entrypoint",
            "bash",
            "-e",
            "TRACE_DISK_OSD=1",
            "-e",
            "TRACE_B2_ZONE=" + name,
            "-e",
            "B4_CEPH_FSID",
            "-e",
            "B4_OSD_FSID",
            "-e",
            "B2_ACCESS",
            "-e",
            "B2_SECRET",
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            "-v",
            lab.volume(name) + ":/var/lib/ceph",
            "-v",
            str(folder) + ":/tls:ro",
            "-v",
            str(folder / "init.sh") + ":/lab/init.sh:ro",
        ],
    )
    wait_ready(cid)
    print(name, "ready", flush=True)
    return cid


def wait_ready(cid):
    try:
        wait(lambda: ready(cid), timeout=360)
    except (ValueError, RuntimeError):
        for line in docker("logs", "--tail", "20", cid).splitlines():
            if not any(
                os.environ[k] in line
                for k in ("B2_ACCESS", "B2_SECRET", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
            ):
                print(line[:240], flush=True)
        raise


def run():
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ca = certificate(folder, extra_dns=("standby",))
        (folder / "init.sh").write_bytes((ROOT / "scripts/b4-rgw-init.sh").read_bytes())
        lab = Lab(stack)
        os.environ.update(
            B2_ACCESS="SYNC" + secrets.token_hex(8),
            B2_SECRET=secrets.token_hex(24),
            AWS_ACCESS_KEY_ID="B2" + secrets.token_hex(8),
            AWS_SECRET_ACCESS_KEY=secrets.token_hex(24),
        )
        primary = zone(lab, folder, "b4")
        docker(
            "exec",
            primary,
            "bash",
            "-ec",
            "radosgw-admin user create --uid=b2-fixture --display-name=fixture "
            '--access-key="$AWS_ACCESS_KEY_ID" --secret="$AWS_SECRET_ACCESS_KEY" >/dev/null',
        )

        def probe(stage, records=None):
            return json.loads(
                docker(
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network",
                    lab.network,
                    "-i",
                    "-e",
                    "AWS_ACCESS_KEY_ID",
                    "-e",
                    "AWS_SECRET_ACCESS_KEY",
                    "-e",
                    "AWS_CA_BUNDLE=/ca.pem",
                    "-e",
                    "AWS_EC2_METADATA_DISABLED=true",
                    "-e",
                    "TRACE_RGW_BUCKET=" + lab.name + "-acceptance",
                    "-e",
                    "TRACE_EVIDENCE_BACKEND=rgw",
                    "-e",
                    "TRACE_RETENTION_DAYS=1",
                    "-v",
                    str(ca) + ":/ca.pem:ro",
                    "-v",
                    str(ROOT / "scripts") + ":/workspace/scripts:ro",
                    "-v",
                    str(ROOT / "libs/trace_evidence/src")
                    + ":/workspace/libs/trace_evidence/src:ro",
                    "--entrypoint",
                    "python",
                    "trace-b4-rgw-client:local",
                    "/workspace/scripts/b2_probe.py",
                    stage,
                    stdin=json.dumps(records),
                    timeout=420,
                )
            )

        probe("bootstrap")
        print("Locked source bucket ready before initial sync", flush=True)
        secondary = zone(lab, folder, "standby")
        probe("sync-policy")
        print("Standby default verified. Finalizing read-only replication.", flush=True)
        docker(
            "exec",
            secondary,
            "bash",
            "-ec",
            "radosgw-admin zone modify --rgw-zonegroup=b4 --rgw-zone=standby "
            "--read-only >/dev/null && "
            "radosgw-admin period update --rgw-realm=b4 --commit >/dev/null",
        )

        def read_only():
            group = json.loads(
                docker("exec", secondary, "radosgw-admin", "zonegroup", "get", "--rgw-zonegroup=b4")
            )
            return any(
                z["name"] == "standby"
                and z["id"] != group["master_zone"]
                and z.get("read_only") is True
                for z in group["zones"]
            )

        wait(read_only, timeout=120)
        docker("restart", secondary)
        wait_ready(secondary)
        wait(read_only, timeout=120)
        records = probe("replicate")
        print("Replication checked. Taking primary offline.", flush=True)
        docker("stop", primary)
        docker("restart", secondary)
        wait_ready(secondary)
        if docker("inspect", "-f", "{{.State.Running}}", primary) != "false":
            raise RuntimeError("Source still available")
        wait(read_only, timeout=120)
        return dict(probe("recover", records), ceph_image=IMAGE, standby_read_only=True)


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, sort_keys=True))
    if not report["standby_default_before"] or not report["standby_default_after"]:
        raise SystemExit("B2 blocked: standby default policy mismatch")
