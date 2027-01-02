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
_ALLOWED_LAB_IMAGES = {
    "trace-b4-release:local": "trace-b4-release:local",
    "trace-b4-release:recheck": "trace-b4-release:recheck",
    "trace-b4-release:cf01": "trace-b4-release:cf01",
    "trace-api:latest": "trace-api:latest",
    "trace-api:production-candidate": "trace-api:production-candidate",
    "trace-api:b6-candidate": "trace-api:b6-candidate",
}


def resolve_lab_image(default: str = "trace-b4-release:local") -> str:
    raw = os.environ.get("TRACE_DASHBOARD_IMAGE", default)
    if raw not in _ALLOWED_LAB_IMAGES:
        raise ValueError(f"Unsupported TRACE_DASHBOARD_IMAGE: {raw}")
    return _ALLOWED_LAB_IMAGES[raw]


def docker(*args):
    binary = shutil.which("docker")
    if not binary:
        raise RuntimeError("Docker required")
    return subprocess.check_output([binary, *args], text=True, timeout=60).strip()  # noqa: S603


def docker_logs(container: str) -> str:
    binary = shutil.which("docker")
    if not binary:
        raise RuntimeError("Docker required")
    return subprocess.check_output(  # noqa: S603
        [binary, "logs", container], stderr=subprocess.STDOUT, timeout=15, text=True
    )


def main():
    combined = "--b6-combined" in sys.argv
    benchmark = combined or "--benchmark" in sys.argv or "--latency" in sys.argv
    dashboard = "--dashboard" in sys.argv
    monitoring = "--monitoring" in sys.argv
    run_notices = "--notices" in sys.argv or monitoring or dashboard or benchmark
    intake = "--intake" in sys.argv
    capture = "--capture-intel" in sys.argv
    payment = "--payment-risk" in sys.argv
    release_notices = (
        payment
        or capture
        or intake
        or "--release-notices" in sys.argv
        or "--out01" in sys.argv
        or run_notices
    )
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
        opa_id, opa = start(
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
        if run_notices:
            # Only the migration host needs published ports. Keep pytest on a
            # separate internal bridge with no external delivery route.
            network = docker("network", "create", "--internal", "notices-" + secrets.token_hex(6))
            stack.callback(docker, "network", "rm", network)
            for alias, cid in (("db", pg), ("opa", opa_id)):
                docker("network", "connect", "--alias", alias, network, cid)
                stack.callback(docker, "network", "disconnect", network, cid)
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
        if "--intake-live" in sys.argv:
            os.environ.update(TRACE_INTAKE_LAB="1", TRACE_SYNTHETIC_RANGE="1")
        if "--evidence-live" in sys.argv:
            os.environ.update(TRACE_CA03_LAB="1", TRACE_EVIDENCE_BACKEND="local")
        if "--dashboard-live" in sys.argv:
            os.environ["TRACE_DASHBOARD_LAB"] = "1"
        if "--graph-live" in sys.argv:
            os.environ["TRACE_GRAPH_LAB"] = "1"
        if any(
            flag in sys.argv
            for flag in (
                "--live",
                "--joined-live",
                "--graph-live",
                "--dashboard-live",
                "--evidence-live",
                "--intake-live",
            )
        ):
            from b7_live import run

            run(stack, start, docker, joined="--joined-live" in sys.argv)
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
        image = "trace-b4-release:local" if release_notices else "trace-api:latest"
        if benchmark:
            image = "trace-api:b6-local" if combined else "trace-api:b6-candidate"
        if dashboard:
            image = resolve_lab_image()
            volume = docker("volume", "create", "cf01-" + secrets.token_hex(6))
            stack.callback(docker, "volume", "rm", volume)
            mount = volume + ":/var/lib/trace/connectors"
            probe = docker(
                "run",
                "-d",
                "--pull=never",
                "--network",
                network,
                "--network-alias",
                "feed-reader",
                "--user",
                "1000:1000",
                "-v",
                mount + ":ro",
                "-e",
                "TRACE_ENABLE_MOCK_CONNECTORS=1",
                "-e",
                "TRACE_CONNECTORS_CONFIG_PATH=/var/lib/trace/connectors/feed.json",
                "-v",
                str(ROOT / "scripts/feed_reader.py") + ":/reader.py:ro",
                "--entrypoint",
                "python",
                image,
                "/reader.py",
            )
            stack.callback(docker, "rm", "-fv", probe)
        if "--release" in sys.argv or release_notices:
            env["TRACE_AUDIT_DATABASE_URL"] = (
                f"postgresql+asyncpg://trace_audit_writer:"
                f"{os.environ['TRACE_AUDIT_WRITER_PASSWORD']}@db:5432/trace_b7_test"
            )
        if "--release" in sys.argv:
            os.environ["POSTGRES_PWD"] = password
            temporal, _ = start(
                7233,
                "--network-alias",
                "temporal",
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
            for _ in range(80):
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
                raise RuntimeError("Release Temporal startup failed")
            env["TRACE_TEST_TEMPORAL_ADDRESS"] = "temporal:7233"
            keys.append("TRACE_TEST_TEMPORAL_ADDRESS")
            guard_volume = docker("volume", "create", "b4-guard-" + secrets.token_hex(6))
            stack.callback(docker, "volume", "rm", guard_volume)
            # mitmproxy drops to UID 1000; a new named volume is owned by root.
            docker(
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--user",
                "0",
                "-v",
                guard_volume + ":/guard",
                "--entrypoint",
                "sh",
                "mitmproxy/mitmproxy:11.0.0",
                "-ec",
                "mkdir -p /guard/quarantine && chown 0:1000 /guard /guard/quarantine "
                "&& chmod 2770 /guard /guard/quarantine",
            )
            range_cid, _ = start(
                8099,
                "--network-alias",
                "scam-range",
                "--network-alias",
                "scam-range.test",
                "-e",
                "PYTHONPATH=/app/src",
                "-v",
                str(ROOT / "scam-range/src") + ":/app/src:ro",
                "trace-scam-range:latest",
            )
            proxy_cid, _ = start(
                8888,
                "--network-alias",
                "mitmproxy-guard",
                "--user",
                "1000:1000",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-e",
                "TRACE_GUARDRAIL_LOG=/var/lib/trace/enclave/guardrail.jsonl",
                "-e",
                "TRACE_QUARANTINE_DIR=/var/lib/trace/enclave/quarantine",
                "-v",
                guard_volume + ":/var/lib/trace/enclave",
                "-v",
                str(ROOT / "deploy/compose/mitmproxy/egress_guard.py")
                + ":/scripts/egress_guard.py:ro",
                "--entrypoint",
                "mitmdump",
                "mitmproxy/mitmproxy:11.0.0",
                "--mode",
                "regular",
                "--listen-host",
                "0.0.0.0",  # noqa: S104 - disposable Docker service, host publication is loopback
                "--listen-port",
                "8888",
                "-s",
                "/scripts/egress_guard.py",
            )
            clam_cid, _ = start(
                3310,
                "--network-alias",
                "clamav",
                "--entrypoint",
                "/usr/sbin/clamd",
                "clamav/clamav:stable",
                "--foreground",
            )
            for _ in range(70):
                try:
                    docker(
                        "exec",
                        range_cid,
                        "python",
                        "-c",
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/healthz')",
                    )
                    docker(
                        "exec",
                        proxy_cid,
                        "python",
                        "-c",
                        "import socket; socket.create_connection(('127.0.0.1',8888),2).close()",
                    )
                    docker(
                        "exec",
                        clam_cid,
                        "sh",
                        "-ec",
                        "printf 'zPING\\0' | nc -w 2 127.0.0.1 3310 | grep -q PONG",
                    )
                    break
                except subprocess.CalledProcessError:
                    time.sleep(2)
            else:
                raise RuntimeError("Release collection services startup failed")
            collection = {
                "TRACE_SCAM_RANGE_URL": "http://scam-range:8099",
                "TRACE_MITMPROXY_URL": "http://mitmproxy-guard:8888",
                "TRACE_CLAMAV_HOST": "clamav",
                "TRACE_CLAMAV_PORT": "3310",
                "TRACE_GUARDRAIL_LOG": "/var/lib/trace/enclave/guardrail.jsonl",
                "TRACE_QUARANTINE_DIR": "/var/lib/trace/enclave/quarantine",
            }
            env.update(collection)
            keys.extend(collection)
            paths = [
                "libs",
                "apps/api",
                "apps/worker-core",
                "apps/worker-enclave",
                "scam-range",
                "eval",
                "config",
                "models/manifest.yaml",
                "pyproject.toml",
                "scripts",
                "tests/security",
            ]
            subprocess.run(  # noqa: S603
                [
                    shutil.which("docker") or "docker",
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network",
                    network,
                    "--group-add",
                    "1000",
                    "-w",
                    "/workspace",
                    "-v",
                    guard_volume + ":/var/lib/trace/enclave",
                    *[opt for key in keys for opt in ("-e", key)],
                    *[
                        opt
                        for path in paths
                        for opt in ("-v", str(ROOT / path) + ":/workspace/" + path + ":ro")
                    ],
                    "--entrypoint",
                    "pytest",
                    "trace-b4-release:local",
                    "-o",
                    "addopts=",
                    "--cov=libs",
                    "--cov-fail-under=80",
                    "-q",
                    "--tb=short",
                ],
                env=env,
                check=True,
            )
            return
        subprocess.run(  # noqa: S603
            [
                shutil.which("docker") or "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                network,
                *[opt for key in keys for opt in ("-e", key)],
                *(
                    ["-v", str(ROOT / "apps/api/tests") + ":/workspace/apps/api/tests:ro"]
                    if benchmark
                    else [
                        "-v",
                        mount,
                        "--user",
                        "1000:1000",
                        "-e",
                        "TRACE_CF01_SHARED_LAB=1",
                        "-e",
                        "HOME=/home/trace",
                    ]
                    if dashboard
                    else [
                        "-v",
                        str(ROOT / "apps/api/src") + ":/workspace/apps/api/src:ro",
                        "-v",
                        str(ROOT / "apps/api/tests") + ":/workspace/apps/api/tests:ro",
                        "-v",
                        str(ROOT / "apps/worker-core/src") + ":/workspace/apps/worker-core/src:ro",
                        "-v",
                        str(ROOT / "apps/worker-enclave/src")
                        + ":/workspace/apps/worker-enclave/src:ro",
                        "-v",
                        str(ROOT / "libs") + ":/workspace/libs:ro",
                        "-v",
                        str(ROOT / "apps/worker-core/tests")
                        + ":/workspace/apps/worker-core/tests:ro",
                    ]
                ),
                *(
                    ["-v", str(ROOT / "eval/fixtures") + ":/workspace/eval/fixtures:ro"]
                    if intake or capture or payment
                    else []
                ),
                "--entrypoint",
                "pytest",
                image,
                *(["--rootdir=/workspace/apps/api"] if release_notices else []),
                "-o",
                "addopts=",
                "-q",
                "--tb=short",
                *(
                    [
                        "/workspace/apps/api/tests/test_phase13_capture_enrichment_payment.py::test_phase13_live_en01_ti01_c08_source_age_connectors_and_11_fields",
                        "/workspace/apps/api/tests/test_phase13b_pending_items.py::test_live_rs01_explain_replay_and_ai_vs_human_separation",
                        "/workspace/apps/api/tests/test_phase5_scoring_api.py::test_pa02_p01_weight_three_scores_60_percent",
                        "/workspace/apps/api/tests/test_phase5_scoring_api.py::test_rs01_rule_weight_change_changes_score",
                        "/workspace/apps/api/tests/test_phase17_joined_e2e_api.py",
                    ]
                    if payment
                    else [
                        "/workspace/apps/api/tests/test_phase13_capture_enrichment_payment.py",
                        "/workspace/apps/api/tests/test_phase13b_pending_items.py"
                        "::test_live_gr02_historical_intel_explicit_and_scope",
                        "-k",
                        "not test_ws_c_all_16",
                    ]
                    if capture
                    else ["/workspace/apps/api/tests/test_phase12_intake_attribution_registry.py"]
                    if intake
                    else ["-s", "/workspace/apps/api/tests/test_phase2_benchmark.py"]
                    if benchmark
                    else [
                        "/workspace/apps/api/tests/test_phase7_verification_notices_exports.py",
                        "/workspace/apps/api/tests/test_phase11_safety_gates.py::test_p05_privacy_markers_and_query_url_contract_isolation",
                        "/workspace/apps/api/tests/test_phase13_capture_enrichment_payment.py::test_ws_b_connector_config_propagation_mock_guard_and_ti_states",
                        "/workspace/apps/api/tests/test_phase16_monitoring_config_dashboard.py::test_cf01_five_dynamic_extensions_and_historical_isolation",
                    ]
                    if dashboard
                    else [
                        "/workspace/apps/worker-core/tests/test_phase16_monitoring_acceptance.py",
                        "/workspace/apps/api/tests/test_phase16_monitoring_config_dashboard.py"
                        "::test_mo01_mo02_schedule_restart_exports_and_phase14_sql",
                        "/workspace/apps/api/tests/test_phase16_monitoring_config_dashboard.py"
                        "::test_scheduled_change_matrix",
                    ]
                    if monitoring
                    else [
                        "/workspace/apps/api/tests/test_phase17_joined_e2e_api.py",
                        "/workspace/apps/api/tests/test_phase7_verification_notices_exports.py",
                        "/workspace/apps/api/tests/test_phase11_safety_gates.py",
                        "/workspace/apps/api/tests/test_phase13b_pending_items.py"
                        "::test_live_rs01_explain_replay_and_ai_vs_human_separation",
                    ]
                    if "--out01" in sys.argv or run_notices
                    else ["/workspace/apps/api/tests/test_phase7_verification_notices_exports.py"]
                    if release_notices
                    else [
                        "tests/test_b74_graph_review.py",
                        "tests/test_phase13b_pending_items.py::test_gr02_all_13_edge_types_carry_evidence_and_commodity_suppressed",
                        "tests/test_phase13b_pending_items.py::test_live_gr02_historical_intel_explicit_and_scope",
                        "tests/test_phase6_graph_monitoring_api.py",
                    ]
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
        if combined or "--latency" in sys.argv:
            from b6_latency import run_latency

            run_latency(
                stack,
                docker,
                pg,
                network,
                image,
                {key: env[key] for key in keys},
                combined=combined,
            )


if __name__ == "__main__":
    main()
