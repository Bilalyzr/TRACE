"""Isolated physical PostgreSQL backup, encrypted offsite restore and TRACE integrity drill."""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "trace-b4-recovery:local"
DB = "trace_b4_test"
DOCKER = shutil.which("docker")
CONFIG = """
[global]
repo1-path=/backup
repo1-retention-full=2
log-level-console=warn
log-path=/tmp/pgbackrest-log
lock-path=/tmp/pgbackrest-lock
spool-path=/tmp/pgbackrest-spool
[trace]
pg1-path=/var/lib/postgresql/data
pg1-socket-path=/var/run/postgresql
"""
INIT = """
install -d -o postgres -g postgres /backup /tmp/pgbackrest-log /tmp/pgbackrest-lock
install -d -o postgres -g postgres /tmp/pgbackrest-spool
printf '%s' "$B4_PG_CONFIG" >/etc/pgbackrest.conf
"""
RESTORE = """
install -d -o postgres -g postgres -m 700 "$PGDATA"
gosu postgres pgbackrest --stanza=trace --type=time --target="$B4_TARGET" \
    --target-action=promote restore
exec gosu postgres postgres -c archive_mode=off
"""


def docker(*args, stdin=None, timeout=300):
    if not DOCKER:
        raise RuntimeError("Docker required")
    result = subprocess.run(  # noqa: S603
        [DOCKER, *args], input=stdin, text=True, capture_output=True, timeout=timeout
    )
    if result.returncode:
        message = result.stderr.strip() or result.stdout.strip()
        for name in (
            "POSTGRES_PASSWORD",
            "B4_APP_PASSWORD",
            "TRACE_AUDIT_WRITER_PASSWORD",
            "TRACE_PII_ENCRYPTION_KEY",
            "RESTIC_PASSWORD",
            "TRACE_DATABASE_URL",
            "TRACE_AUDIT_DATABASE_URL",
            "B4_ADMIN_DATABASE_URL",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        ):
            if os.environ.get(name):
                message = message.replace(os.environ[name], "[redacted]")
        raise RuntimeError(f"Docker {args[0]} failed: {message[-3000:]}")
    return (result.stdout + result.stderr if args[0] == "logs" else result.stdout).strip()


def wait(predicate, timeout=120):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            if value := predicate():
                return value
        except RuntimeError as exc:
            last = exc
        time.sleep(0.5)
    raise RuntimeError(f"Readiness timed out: {last}")


def wait_postgres(container, predicate, timeout=120):
    try:
        return wait(predicate, timeout=timeout)
    except RuntimeError as error:
        raise RuntimeError(docker("logs", "--tail", "40", container)) from error


def sql(container, statement):
    return docker(
        "exec",
        "-i",
        container,
        "psql",
        "-XAtq",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        DB,
        stdin=statement,
    )


def reconcile(rows, anchor=None, *, appended=False):
    """Independently check the event chain and anchor every stored column."""
    previous = "0" * 64
    last = 0
    digest = hashlib.sha256()
    if anchor is not None and (
        type(anchor.get("count")) is not int
        or anchor["count"] < 1
        or any(not re.fullmatch("[0-9a-f]{64}", anchor.get(k, "")) for k in ("tip", "rows_sha256"))
    ):
        raise ValueError("Invalid audit anchor")
    count = 0
    for count, row in enumerate(rows, 1):
        seq = row["seq_no"]
        if type(seq) is not int or seq <= last or row["prev_hash"] != previous:
            raise ValueError(f"Broken audit ordering or link at {seq}")
        payload = {k: row[k] for k in ("actor", "action", "object_ref", "details")}
        timestamp = datetime.fromisoformat(row["ts"])
        if timestamp.tzinfo is None:
            raise ValueError("Audit timestamp missing timezone")
        payload["ts"] = timestamp.astimezone(UTC).isoformat(timespec="microseconds")
        data = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        previous = hashlib.sha256((previous + data).encode()).hexdigest()
        if previous != row["hash"]:
            raise ValueError(f"Audit content mismatch at {seq}")
        digest.update((json.dumps(row, sort_keys=True) + "\n").encode())
        last = seq
        if (
            anchor
            and count == anchor["count"]
            and (digest.hexdigest() != anchor["rows_sha256"] or previous != anchor["tip"])
        ):
            raise ValueError("Original audit prefix changed")
    if not count or (anchor and count < anchor["count"]):
        raise ValueError("Empty or truncated audit history")
    if anchor and (count > anchor["count"]) != appended:
        raise ValueError("Unexpected audit length")
    return {"count": count, "tip": previous, "rows_sha256": digest.hexdigest()}


def audit_snapshot(container, anchor=None, *, appended=False):
    raw = sql(
        container,
        """
        BEGIN READ ONLY;
        SET LOCAL TIME ZONE 'UTC';
        SELECT row_to_json(e) FROM audit_event e ORDER BY seq_no;
        COMMIT;
    """,
    )
    return reconcile([json.loads(line) for line in raw.splitlines()], anchor, appended=appended)


def pgbackrest(container, *args):
    return docker("exec", "--user", "postgres", container, "pgbackrest", "--stanza=trace", *args)


class Lab:
    def __init__(self, stack):
        self.stack = stack
        self.name = "trace-b4-" + secrets.token_hex(6)
        self.network = docker("network", "create", "--internal", self.name)
        stack.callback(docker, "network", "rm", self.network)

    def volume(self, suffix):
        name = docker("volume", "create", self.name + "-" + suffix)
        self.stack.callback(docker, "volume", "rm", name)
        return name

    def start(self, alias, image, *args, options=()):
        cid = docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            self.network,
            "--network-alias",
            alias,
            "--label",
            "trace.b4=" + self.name,
            *options,
            image,
            *args,
        )
        self.stack.callback(docker, "rm", "-fv", cid)
        return cid

    def api(self, mode, source, *, restored=False):
        host = "restored" if restored else "writer"
        os.environ.update(
            TRACE_DATABASE_URL=f"postgresql+asyncpg://trace_app:{os.environ['B4_APP_PASSWORD']}@{host}:5432/{DB}",
            TRACE_AUDIT_DATABASE_URL=f"postgresql+asyncpg://trace_audit_writer:{os.environ['TRACE_AUDIT_WRITER_PASSWORD']}@{host}:5432/{DB}",
            B4_ADMIN_DATABASE_URL=f"postgresql+asyncpg://postgres:{os.environ['POSTGRES_PASSWORD']}@{host}:5432/{DB}",
        )
        keys = [
            "TRACE_DATABASE_URL",
            "TRACE_AUDIT_DATABASE_URL",
            "B4_ADMIN_DATABASE_URL",
            "TRACE_PII_ENCRYPTION_KEY",
            "TRACE_AUDIT_WRITER_PASSWORD",
            "TRACE_EVIDENCE_DIR",
            "TRACE_EVIDENCE_BACKEND",
            "TRACE_OPA_URL",
            "TRACE_OPENBAO_TOKEN",
            "TRACE_TSA_URL",
            "TRACE_RUN_INTEGRATION_TESTS",
            "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX",
            "B4_EXPECTED",
        ]
        mount = f"type=volume,source={source},target=/evidence"
        if restored:
            mount += ",volume-subpath=evidence"
        return docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            self.network,
            *[part for key in keys if key in os.environ for part in ("-e", key)],
            "--mount",
            mount,
            "-v",
            str(ROOT / "apps/api/src") + ":/workspace/apps/api/src:ro",
            "-v",
            str(ROOT / "apps/api/db") + ":/workspace/apps/api/db:ro",
            "-v",
            str(ROOT / "apps/worker-core/src") + ":/workspace/apps/worker-core/src:ro",
            "-v",
            str(ROOT / "libs/trace_evidence/src") + ":/workspace/libs/trace_evidence/src:ro",
            "-v",
            str(ROOT / "scripts") + ":/workspace/scripts:ro",
            "--entrypoint",
            "python",
            "trace-api:latest",
            "/workspace/scripts/b4_fixture.py",
            mode,
        )


def archive_current(writer):
    segment = sql(writer, "select pg_walfile_name(pg_current_wal_lsn());")
    sql(writer, "select pg_switch_wal();")
    wait(
        lambda: (
            sql(writer, "select coalesce(last_archived_wal,'') from pg_stat_archiver;") >= segment
        )
    )
    proof = "/tmp/pgbackrest-spool/b4-wal-" + secrets.token_hex(6)  # noqa: S108
    pgbackrest(writer, "archive-get", segment, proof)
    docker("exec", writer, "test", "-s", proof)
    docker("exec", writer, "rm", "-f", proof)
    return segment


def backup_info(writer):
    stanza = json.loads(pgbackrest(writer, "info", "--output=json"))[0]
    if stanza["status"]["code"] != 0:
        raise RuntimeError("Backup inventory unhealthy")
    return stanza


def run(cadence):
    with ExitStack() as stack:
        lab = Lab(stack)
        repo, evidence, offsite, recovered = (
            lab.volume(n) for n in ("repo", "evidence", "offsite", "restore")
        )
        os.environ.update(
            POSTGRES_PASSWORD=secrets.token_hex(24),
            POSTGRES_DB=DB,
            TRACE_AUDIT_WRITER_PASSWORD=secrets.token_hex(24),
            B4_APP_PASSWORD=secrets.token_hex(24),
            TRACE_PII_ENCRYPTION_KEY=secrets.token_hex(32),
            RESTIC_PASSWORD=secrets.token_hex(32),
            TRACE_EVIDENCE_DIR="/evidence",
            TRACE_EVIDENCE_BACKEND="local",
            TRACE_OPA_URL="http://opa:8181/v1/data/trace/authz",
            TRACE_OPENBAO_TOKEN="",
            TRACE_TSA_URL="",
            TRACE_RUN_INTEGRATION_TESTS="1",
            B4_PG_CONFIG=CONFIG,
        )
        writer = lab.start(
            "writer",
            IMAGE,
            "-ec",
            INIT
            + """
exec docker-entrypoint.sh postgres -c archive_mode=on -c archive_timeout=300s \
    -c 'archive_command=pgbackrest --stanza=trace archive-push %p'
""",
            options=(
                "-e",
                "POSTGRES_PASSWORD",
                "-e",
                "POSTGRES_DB",
                "-e",
                "B4_PG_CONFIG",
                "-v",
                repo + ":/backup",
                "--entrypoint",
                "bash",
            ),
        )
        lab.start(
            "opa",
            "openpolicyagent/opa:1.0.0",
            "run",
            "--server",
            "--addr=0.0.0.0:8181",
            "/policies/authz.rego",
            options=(
                "-v",
                str(ROOT / "policies") + ":/policies:ro",
            ),
        )
        wait_postgres(
            writer,
            lambda: (
                "accepting connections"
                in docker(
                    "exec", writer, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", DB
                )
            ),
        )
        pgbackrest(writer, "stanza-create")
        pgbackrest(writer, "check", "--archive-timeout=60")
        os.environ["TRACE_DATABASE_URL"] = (
            f"postgresql+asyncpg://postgres:{os.environ['POSTGRES_PASSWORD']}@writer:5432/{DB}"
        )
        os.environ["TRACE_AUDIT_DATABASE_URL"] = os.environ["TRACE_DATABASE_URL"]
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            lab.network,
            "-e",
            "TRACE_DATABASE_URL",
            "-e",
            "TRACE_AUDIT_DATABASE_URL",
            "-e",
            "TRACE_AUDIT_WRITER_PASSWORD",
            "-v",
            str(ROOT / "apps/api/db") + ":/workspace/apps/api/db:ro",
            "--entrypoint",
            "python",
            "trace-api:latest",
            "-m",
            "alembic",
            "upgrade",
            "head",
        )
        # The normal app role and append-only writer remain independent in the restore.
        docker(
            "exec",
            "-i",
            "-e",
            "B4_APP_PASSWORD",
            writer,
            "psql",
            "-Xq",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            DB,
            stdin=r"""
\getenv app_password B4_APP_PASSWORD
CREATE ROLE trace_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE ON SCHEMA public TO trace_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO trace_app;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO trace_app;
REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON TABLE audit_event FROM trace_app;
""".lstrip(),
        )
        pgbackrest(writer, "backup", "--type=full", "--archive-timeout=60")
        # Docker creates a root-owned volume. Only initialize its empty mount point.
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--user",
            "0",
            "-v",
            evidence + ":/evidence",
            "--entrypoint",
            "chown",
            "trace-api:latest",
            "trace:trace",
            "/evidence",
        )
        fixture = json.loads(lab.api("seed", evidence))
        anchor = audit_snapshot(writer)
        if (anchor["count"], anchor["tip"]) != (fixture["audit_count"], fixture["audit_hash"]):
            raise RuntimeError("Source audit verifiers disagree")
        os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"] = fixture["trusted_public_key"]
        os.environ["B4_EXPECTED"] = json.dumps(fixture)
        pgbackrest(writer, "backup", "--type=diff", "--archive-timeout=60")
        inventory = backup_info(writer)
        backups = inventory["backup"]
        if {b["type"] for b in backups} != {"full", "diff"}:
            raise RuntimeError("Full and differential backup inventory missing")

        acknowledged = {}
        for index in range(20):
            reference = f"B4-ACK-{index:02}"
            sql(
                writer,
                f"INSERT INTO complaint(id,external_ref,ncrp_id,unit,district) "  # noqa: S608
                f"VALUES (gen_random_uuid(),'{reference}','{reference}','lab','north');",
            )
            acknowledged[reference] = datetime.now(UTC)
            time.sleep(cadence)
        # PostgreSQL's clock defines the PITR target, host receipt times define RPO.
        target = sql(writer, "select clock_timestamp();")
        time.sleep(1)
        sql(
            writer,
            "INSERT INTO complaint(id,external_ref,ncrp_id,unit,district) "
            "VALUES (gen_random_uuid(),'B4-POST-TARGET','B4-POST-TARGET','lab','north');",
        )
        archived = archive_current(writer)
        pgbackrest(writer, "check", "--archive-timeout=60")
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--user",
            "postgres",
            "-v",
            repo + ":/backup:ro",
            "--entrypoint",
            "pgbackrest",
            IMAGE,
            "--no-config",
            "--stanza=trace",
            "--repo1-type=posix",
            "--repo1-path=/backup",
            "--log-level-file=off",
            "verify",
        )

        def restic(*args, target=False):
            mounts = [
                "-v",
                offsite + ":/offsite",
                "-v",
                repo + ":/backup:ro",
                "-v",
                evidence + ":/evidence:ro",
            ]
            if target:
                mounts += ["-v", recovered + ":/restore"]
            return docker(
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "-e",
                "RESTIC_PASSWORD",
                "-e",
                "RESTIC_REPOSITORY=/offsite",
                *mounts,
                "--entrypoint",
                "restic",
                IMAGE,
                *args,
            )

        restic("init")
        restic("backup", "--tag", "trace-pgbackrest", "/backup", "/evidence")
        snapshots = json.loads(restic("snapshots", "--json", "--tag", "trace-pgbackrest"))
        if len(snapshots) != 1:
            raise RuntimeError("Offsite snapshot inventory mismatch")
        snapshot = snapshots[0]["id"]
        restic("check", "--read-data")

        t0 = datetime.now(UTC)
        docker("kill", writer)
        restic("restore", snapshot, "--target", "/restore", target=True)
        os.environ["B4_TARGET"] = target
        restored = lab.start(
            "restored",
            IMAGE,
            "-ec",
            INIT.replace(
                "install -d -o postgres -g postgres /backup ", "install -d -o postgres -g postgres "
            )
            + RESTORE,
            options=(
                "-e",
                "B4_PG_CONFIG",
                "-e",
                "B4_TARGET",
                "--mount",
                f"type=volume,source={recovered},target=/backup,volume-subpath=backup,readonly",
                "--entrypoint",
                "bash",
            ),
        )
        wait_postgres(
            restored, lambda: sql(restored, "select not pg_is_in_recovery();") == "t", timeout=180
        )
        recovered_ids = set(
            sql(
                restored, "select ncrp_id from complaint where ncrp_id like 'B4-ACK-%';"
            ).splitlines()
        )
        if recovered_ids != set(acknowledged):
            raise RuntimeError("Acknowledged complaint IDs differ after restore")
        if sql(restored, "select count(*) from complaint where ncrp_id='B4-POST-TARGET';") != "0":
            raise RuntimeError("Point-in-time recovery included a post-target change")
        tc = max(acknowledged[ref] for ref in recovered_ids)
        baseline = audit_snapshot(restored, anchor)
        validation = json.loads(lab.api("validate", recovered, restored=True))
        final = audit_snapshot(restored, anchor, appended=True)
        validation["independent_audit"] = {
            "source": anchor,
            "restored": baseline,
            "after_validation": final,
            "original_prefix_preserved": True,
        }
        sql(
            restored,
            "INSERT INTO complaint(id,external_ref,ncrp_id,unit,district) "
            "VALUES (gen_random_uuid(),'B4-RESTORED','B4-RESTORED','lab','north');",
        )
        if sql(restored, "select count(*) from complaint where ncrp_id='B4-RESTORED';") != "1":
            raise RuntimeError("Recovered database is not writable")
        t1 = datetime.now(UTC)
        rpo, rto = (t0 - tc).total_seconds(), (t1 - t0).total_seconds()
        if not 0 <= rpo <= 900 or not 0 <= rto <= 14400:
            raise RuntimeError(f"Recovery objective failed: RPO {rpo:.2f}, RTO {rto:.2f}")
        return {
            "environment": "single-host isolated POSIX repository recovery",
            "t0_outage": t0.isoformat(),
            "tc_latest_acknowledged_recovered": tc.isoformat(),
            "t1_verified_restoration": t1.isoformat(),
            "rpo_seconds": round(rpo, 3),
            "rto_seconds": round(rto, 3),
            "accepted_count": len(acknowledged),
            "recovered_count": len(recovered_ids),
            "post_target_excluded": True,
            "backup_types": [b["type"] for b in backups],
            "archived_wal": archived,
            "restic_snapshot": snapshot,
            "restic_full_data_check": True,
            "read_only_mirror_verified": True,
            "validation": validation,
            "cadence_seconds": cadence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cadence-seconds", type=float, default=1)
    args = parser.parse_args()
    if not 0 <= args.cadence_seconds <= 60:
        parser.error("Cadence must be between 0 and 60 seconds")
    print(json.dumps(run(args.cadence_seconds), indent=2, sort_keys=True))
