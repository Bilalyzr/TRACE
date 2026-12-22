"""Run approval integration tests on disposable Docker PostgreSQL and OPA."""

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def docker(*args):
    binary = shutil.which("docker")
    if not binary:
        raise RuntimeError("Docker required")
    return subprocess.check_output([binary, *args], text=True, timeout=60).strip()  # noqa: S603


def main():
    with ExitStack() as stack:
        network = docker("network", "create", "b7-" + secrets.token_hex(6))
        stack.callback(docker, "network", "rm", network)

        def start(port, *args):
            cid = docker(
                "run", "--pull=never", "--network", network, "-d", "-p", f"127.0.0.1::{port}", *args
            )
            stack.callback(docker, "rm", "-fv", cid)
            return cid, docker("port", cid, str(port)).split(":")[-1]

        password = secrets.token_hex(24)
        os.environ["POSTGRES_PASSWORD"] = password
        pg, port = start(
            5432,
            "--network-alias",
            "db",
            "-e",
            "POSTGRES_PASSWORD",
            "-e",
            "POSTGRES_DB=trace_b7_test",
            "pgvector/pgvector:pg16",
        )
        _, opa = start(
            8181,
            "--network-alias",
            "opa",
            "-v",
            str(ROOT / "policies") + ":/policies:ro",
            "openpolicyagent/opa:1.0.0",
            "run",
            "--server",
            "--addr=0.0.0.0:8181",
            "/policies/authz.rego",
        )
        url = f"postgresql+asyncpg://postgres:{password}@127.0.0.1:{port}/trace_b7_test"
        os.environ.update(
            TRACE_DATABASE_URL=url,
            TRACE_AUDIT_DATABASE_URL=url,
            TRACE_RUN_INTEGRATION_TESTS="1",
            TRACE_EVIDENCE_BACKEND="local",
            TRACE_EVIDENCE_DIR=stack.enter_context(tempfile.TemporaryDirectory()),
            TRACE_PII_ENCRYPTION_KEY=secrets.token_hex(32),
            TRACE_AUDIT_WRITER_PASSWORD=secrets.token_hex(24),
            TRACE_OPA_URL=f"http://127.0.0.1:{opa}/v1/data/trace/authz",
            TRACE_OPENBAO_TOKEN="",
            TRACE_TSA_URL="",
        )
        for _ in range(30):
            try:
                docker("exec", pg, "pg_isready", "-h", "127.0.0.1", "-U", "postgres")
                break
            except subprocess.CalledProcessError:
                time.sleep(1)
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT / "apps/api", check=True
        )
        if "--workflow" in sys.argv:
            import asyncio

            from b6_scenario import run as workflow_run

            os.environ.update(TRACE_SYNTHETIC_RANGE="1", POSTGRES_PWD=password)
            options = []
            for role in ("ADMIN", "CORE", "ENCLAVE"):
                key = f"NATS_{role}_PASSWORD"
                os.environ[key] = "T" + secrets.token_hex(20)
                options.extend(["-e", key])
            _, broker = start(
                4222,
                *options,
                "-v",
                str(ROOT / "deploy/compose/nats/nats-server.conf") + ":/broker.conf:ro",
                "nats:2.10-alpine",
                "-c",
                "/broker.conf",
            )
            temporal, tport = start(
                7233,
                "-e",
                "DB=postgres12",
                "-e",
                "POSTGRES_SEEDS=db",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PWD",
                "-e",
                "DB_PORT=5432",
                "-e",
                "NUM_HISTORY_SHARDS=4",
                "temporalio/auto-setup:1.25.2",
            )
            address = docker(
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                temporal,
            )
            for _ in range(60):
                try:
                    docker(
                        "exec",
                        temporal,
                        "temporal",
                        "operator",
                        "namespace",
                        "describe",
                        "--address",
                        address + ":7233",
                        "--namespace",
                        "default",
                    )
                    break
                except subprocess.CalledProcessError:
                    time.sleep(2)
            else:
                raise RuntimeError("Temporal startup failed")
            asyncio.run(workflow_run(url, int(broker), int(tport), migrated=True))
            return
        if "--live" in sys.argv:
            from b7_live import run

            run(stack, start, docker)
            return
        db = f"postgresql+asyncpg://postgres:{password}@db:5432/trace_b7_test"
        env = {
            **os.environ,
            "TRACE_DATABASE_URL": db,
            "TRACE_AUDIT_DATABASE_URL": db,
            "TRACE_OPA_URL": "http://opa:8181/v1/data/trace/authz",
            "TRACE_EVIDENCE_DIR": "/tmp/evidence",  # noqa: S108 - private disposable container
        }
        keys = [
            "TRACE_DATABASE_URL",
            "TRACE_AUDIT_DATABASE_URL",
            "TRACE_OPA_URL",
            "TRACE_EVIDENCE_DIR",
            "TRACE_RUN_INTEGRATION_TESTS",
            "TRACE_EVIDENCE_BACKEND",
            "TRACE_PII_ENCRYPTION_KEY",
            "TRACE_TSA_URL",
            "TRACE_OPENBAO_TOKEN",
        ]
        subprocess.run(  # noqa: S603
            [
                shutil.which("docker") or "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                network,
                *[opt for key in keys for opt in ("-e", key)],
                "-v",
                str(ROOT / "apps/api/src") + ":/workspace/apps/api/src:ro",
                "-v",
                str(ROOT / "apps/api/tests") + ":/workspace/apps/api/tests:ro",
                "-v",
                str(ROOT / "apps/worker-core/src") + ":/workspace/apps/worker-core/src:ro",
                "-v",
                str(ROOT / "libs/trace_evidence/src") + ":/workspace/libs/trace_evidence/src:ro",
                "--entrypoint",
                "pytest",
                "trace-api:latest",
                "-o",
                "addopts=",
                "-q",
                "--tb=short",
                *(
                    ["tests/test_b74_graph_review.py", "tests/test_phase6_graph_monitoring_api.py"]
                    if "--graph" in sys.argv
                    else [
                        "tests/test_phase4_evidence_api.py",
                        "tests/test_phase7_verification_notices_exports.py",
                    ]
                    if "--evidence" in sys.argv
                    else [
                        "tests/test_phase7_verification_notices_exports.py",
                        "tests/test_auth_and_routes.py",
                    ]
                ),
            ],
            env=env,
            check=True,
        )


if __name__ == "__main__":
    main()
