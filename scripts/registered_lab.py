"""Offline browser acceptance with registered Temporal and enclave workers."""

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path

import httpx
from b4_recovery_drill import ROOT, Lab, docker, wait
from b4_rgw_drill import provision
from b7_live import realm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRODUCTION = os.environ.get("TRACE_PRODUCTION_IMAGES") == "1"
TAG = "production-candidate" if PRODUCTION else "latest"
if PRODUCTION and os.getenv("TRACE_REGISTERED_DEMO") == "1":
    TAG = "b6-local"
API = (
    "trace-api:b6-candidate"
    if TAG == "production-candidate" and os.getenv("TRACE_B6_IMAGE") == "1"
    else f"trace-api:{TAG}"
)
ENCLAVE = f"trace-worker-enclave:{TAG}"


def env(*keys):
    return [arg for key in keys for arg in ("-e", key)]


def mount(src, dest):
    return ["-v", f"{src}:{dest}:ro"]


def port(cid, number):
    return docker("port", cid, str(number)).split(":")[-1]


def ready(cid, predicate):
    if docker("inspect", "-f", "{{.State.Running}}", cid) != "true":
        raise ValueError("Service exited: " + docker("logs", "--tail", "15", cid))
    return predicate()


def setup(stack, folder, *, persistent=None):
    core = Lab(stack) if persistent is None else persistent.lab(stack)
    enclave = Lab(stack) if persistent is None else persistent.lab(stack)
    front = docker("network", "create", core.name + "-ui")
    stack.callback(docker, "network", "rm", front)

    # Only the browser-facing services publish ephemeral loopback ports.
    def publish(alias, number, image, *args, options=()):
        host_port = "" if persistent is None else {"keycloak": "4198", "api": "4199"}[alias]
        cid = docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            front,
            "-p",
            f"127.0.0.1:{host_port}:{number}",
            "--network-alias",
            alias,
            *options,
            image,
            *args,
        )
        stack.callback(docker, "rm", "-fv", cid)
        if persistent is not None:
            persistent.services[alias] = cid
            persistent.front = front
        docker("network", "connect", "--alias", alias, core.network, cid)
        return cid, port(cid, number)

    realm_dir = folder / "realm"
    realm_dir.mkdir()
    if persistent is None:
        realm(realm_dir, joined=True)
    else:
        persistent.accounts(realm_dir)
    kc, kp = publish(
        "keycloak",
        8080,
        "quay.io/keycloak/keycloak:26.0",
        "start-dev",
        "--import-realm",
        options=mount(realm_dir, "/opt/keycloak/data/import"),
    )
    issuer = f"http://127.0.0.1:{kp}/realms/trace-b7-test"
    password = secrets.token_hex(24)
    audit = secrets.token_hex(24)
    os.environ.update(
        POSTGRES_PASSWORD=password,
        POSTGRES_PWD=password,
        TRACE_DATABASE_URL=f"postgresql+asyncpg://postgres:{password}@db:5432/registered_test",
        TRACE_AUDIT_DATABASE_URL=f"postgresql+asyncpg://trace_audit_writer:{audit}@db:5432/registered_test",
        TRACE_AUDIT_WRITER_PASSWORD=audit,
        TRACE_PII_ENCRYPTION_KEY=secrets.token_hex(32),
        TRACE_OIDC_ISSUER=issuer,
        VITE_OIDC_ISSUER=issuer,
        TRACE_REGISTERED_LAB="1",
        TRACE_OIDC_JWKS_URL="http://keycloak:8080/realms/trace-b7-test/protocol/openid-connect/certs",
        TRACE_SYNTHETIC_RANGE="1",
        TRACE_TEMPORAL_ADDR="temporal:7233",
        TRACE_OPA_URL="http://opa:8181/v1/data/trace/authz",
    )
    db = core.start(
        "db",
        "pgvector/pgvector:pg16",
        options=[
            *env("POSTGRES_PASSWORD"),
            "-e",
            "POSTGRES_DB=registered_test",
            *mount(
                ROOT / "deploy/compose/postgres/01-init.sql", "/docker-entrypoint-initdb.d/init.sql"
            ),
        ],
    )
    core.start(
        "opa",
        "openpolicyagent/opa:1.0.0",
        "run",
        "--server",
        "--addr=:8181",
        "/policies",
        options=mount(ROOT / "policies", "/policies"),
    )
    core.start("valkey", "valkey/valkey:8-alpine")
    wait(lambda: docker("exec", db, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"))
    temporal = core.start(
        "temporal",
        "temporalio/auto-setup:1.25.2",
        options=[
            *env("POSTGRES_PWD"),
            "-e",
            "DB=postgres12",
            "-e",
            "POSTGRES_SEEDS=db",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "DB_PORT=5432",
            "-e",
            "NUM_HISTORY_SHARDS=4",
        ],
    )
    roles = ("ADMIN", "CORE", "ENCLAVE")
    for role in roles:
        # A leading digit can make the NATS config parser interpret hex as a number.
        os.environ[f"NATS_{role}_PASSWORD"] = "lab_" + secrets.token_hex(24)
    broker = core.start(
        "nats",
        "nats:2.10-alpine",
        "-c",
        "/broker.conf",
        options=[
            *env(*(f"NATS_{role}_PASSWORD" for role in roles)),
            *mount(ROOT / "deploy/compose/nats/nats-server.conf", "/broker.conf"),
        ],
    )
    docker("network", "connect", "--alias", "nats", enclave.network, broker)
    wait(
        lambda: ready(
            broker, lambda: docker("exec", broker, "wget", "-qO-", "http://127.0.0.1:8222/healthz")
        )
    )
    print("Provisioning single-host Ceph Object Lock", flush=True)
    _, rgw, ca, storage_keys = provision(
        core, stack, durable=folder / "tls" if persistent else None
    )
    docker("network", "connect", "--alias", "rgw", enclave.network, rgw)
    storage = [*env(*storage_keys), *mount(ca, "/tls/ca.pem")]
    common = [
        *storage,
        *env("TRACE_SYNTHETIC_RANGE"),
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
    ]
    app = [
        *common,
        *env(
            "TRACE_DATABASE_URL",
            "TRACE_AUDIT_DATABASE_URL",
            "TRACE_AUDIT_WRITER_PASSWORD",
            "TRACE_PII_ENCRYPTION_KEY",
            "TRACE_OPA_URL",
        ),
    ]
    if not PRODUCTION:
        app.extend(
            [
                *mount(ROOT / "libs", "/workspace/libs"),
                *mount(ROOT / "apps/api", "/workspace/apps/api"),
                *mount(ROOT / "apps/worker-core", "/workspace/apps/worker-core"),
                *mount(ROOT / "config", "/workspace/config"),
            ]
        )
    docker(
        "run",
        "--rm",
        "--pull=never",
        "--network",
        core.network,
        *app,
        API,
        "alembic",
        "upgrade",
        "head",
    )
    docker(
        "run",
        "--rm",
        "--pull=never",
        "--network",
        core.network,
        *env("NATS_ADMIN_PASSWORD"),
        API,
        "python",
        "-c",
        """import asyncio, os, nats
async def init():
    nc = await nats.connect("nats://nats:4222", user="nats_admin",
                            password=os.environ["NATS_ADMIN_PASSWORD"])
    for kind in ("collect", "enrich"):
        for direction in ("request", "result"):
            subject = f"{kind}.{direction}"
            await nc.jetstream().add_stream(name=f"{kind}_{direction}".upper(), subjects=[subject])
    await nc.drain()
asyncio.run(init())""",
    )
    feed = core.volume("connectors") + ":/var/lib/trace/connectors"
    feed_env = ["-e", "TRACE_CONNECTORS_CONFIG_PATH=/var/lib/trace/connectors/feed.json"]
    enclave_options = [*feed_env, "-v", feed + ":ro"]
    if not PRODUCTION:
        # Reuse the cached API image's S3 client in older enclave images.
        sdk = enclave.volume("sdk")
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--user",
            "0",
            "-v",
            sdk + ":/sdk",
            API,
            "python",
            "-c",
            """import importlib.util, shutil
for name in ('boto3','botocore','jmespath','s3transfer'):
    shutil.copytree(importlib.util.find_spec(name).submodule_search_locations[0], '/sdk/'+name)""",
        )
        enclave_options.extend(
            [
                *mount(ROOT / "libs", "/workspace/libs"),
                *mount(ROOT / "apps/worker-enclave", "/workspace/apps/worker-enclave"),
                "-v",
                sdk + ":/sdk:ro",
                "-e",
                "PYTHONPATH=/sdk:/workspace/apps/worker-enclave/src",
            ]
        )
    for role in ("CORE", "ENCLAVE"):
        key = Ed25519PrivateKey.generate()
        os.environ[f"TRACE_{role}_ED25519_PRIVATE_KEY_HEX"] = key.private_bytes_raw().hex()
        os.environ[f"TRACE_{role}_TRUSTED_PUBLIC_KEYS_HEX"] = (
            key.public_key().public_bytes_raw().hex()
        )
    fixture = folder / "fixture"
    fixture.mkdir()
    enclave.start(
        "scam-range.test",
        "trace-scam-range:latest",
        options=[
            *mount(ROOT / "scam-range/src", "/fixture-src"),
            *mount(fixture, "/scenario"),
            "-e",
            "PYTHONPATH=/fixture-src",
            "-e",
            "TRACE_RANGE_ROTATION=/scenario/rotate",
        ],
    )
    enclave.start(
        "mitmproxy-guard",
        "mitmproxy/mitmproxy:11.0.0",
        "mitmdump",
        "--listen-port",
        "8888",
        "-s",
        "/guard.py",
        options=[
            *env("TRACE_SYNTHETIC_RANGE"),
            *mount(ROOT / "deploy/compose/mitmproxy/egress_guard.py", "/guard.py"),
        ],
    )
    os.environ["TRACE_NATS_URL"] = (
        "nats://enclave_worker:" + os.environ["NATS_ENCLAVE_PASSWORD"] + "@nats:4222"
    )
    command = ["-m", "trace_worker_enclave.worker"]
    if os.getenv("TRACE_LAB_CA") == "1":
        if PRODUCTION:
            raise ValueError("Capture fault fixtures require the disposable source lab")
        # Inject only a failed DNS lookup for one reserved URL after installing guards.
        command = [
            "-c",
            """
from trace_worker_enclave import collector, worker
setup = collector._setup_context_guardrails
async def guarded(context, blocks):
    await setup(context, blocks)
    await context.route("http://scam-range.test:8099/sites/ca02-10",
                        lambda route: route.abort("namenotresolved"))
collector._setup_context_guardrails = guarded
worker.main()
""",
        ]
    collector = enclave.start(
        "worker-enclave",
        ENCLAVE,
        "python",
        *command,
        options=[
            *common,
            *env(
                "TRACE_NATS_URL",
                "TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX",
                "TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX",
            ),
            *enclave_options,
            "-e",
            "TRACE_MITMPROXY_URL=http://mitmproxy-guard:8888",
            "--shm-size=512m",
        ],
    )
    wait(
        lambda: ready(
            temporal,
            lambda: docker(
                "exec",
                temporal,
                "temporal",
                "operator",
                "cluster",
                "health",
                "--address",
                "temporal:7233",
            ),
        ),
        timeout=180,
    )
    os.environ["TRACE_NATS_URL"] = (
        "nats://core_worker:" + os.environ["NATS_CORE_PASSWORD"] + "@nats:4222"
    )
    if os.getenv("TRACE_LAB_CA") == "1":
        # One serial browser consumer in this lab. Keep waiting work in Temporal.
        app_limit = ["-e", "TRACE_MAX_CONCURRENT_ACTIVITIES=1"]
    else:
        app_limit = []
    worker = core.start(
        "worker-core",
        API,
        "python",
        "-m",
        "trace_worker_core.workflows.worker",
        options=[
            *app,
            *app_limit,
            *env(
                "TRACE_TEMPORAL_ADDR",
                "TRACE_NATS_URL",
                "TRACE_CORE_ED25519_PRIVATE_KEY_HEX",
                "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX",
            ),
        ],
    )
    directory = folder / "addressees.yaml"
    directory.write_text(
        "registrars:\n  default:\n    name: Lab Registrar\n"
        "    role: Registrar\n    email: review@scam-range.test\n"
    )
    api, ap = publish(
        "api",
        8000,
        API,
        "python",
        "-m",
        "uvicorn",
        "trace_api.main:app",
        "--host",
        "0.0.0.0",  # noqa: S104 - isolated container published only on loopback
        "--port",
        "8000",
        "--no-access-log",
        options=[
            *app,
            *env(
                "TRACE_OIDC_ISSUER", "TRACE_OIDC_JWKS_URL", "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"
            ),
            *feed_env,
            "-v",
            feed,
            *mount(directory, "/lab/addressees.yaml"),
            "-e",
            "TRACE_ADDRESSEES_PATH=/lab/addressees.yaml",
        ],
    )
    for cid in (worker, collector):
        wait(
            lambda cid=cid: ready(
                cid,
                lambda: docker("exec", cid, "cat", "/tmp/trace-ready") or True,  # noqa: S108
            )
        )
    print("Registered workers ready", flush=True)
    if PRODUCTION:
        os.environ["TRACE_LAB_FEED_READER"] = collector
    os.environ.update(
        TRACE_TEST_API=f"http://127.0.0.1:{ap}",
        TRACE_LAB_DB=db,
        TRACE_LAB_ROTATION=str(fixture / "rotate"),
    )

    def healthy(url):
        try:
            return httpx.get(url, trust_env=False, timeout=3).is_success
        except httpx.HTTPError:
            return False

    wait(lambda: ready(kc, lambda: healthy(issuer + "/.well-known/openid-configuration")))
    wait(lambda: ready(api, lambda: healthy(os.environ["TRACE_TEST_API"] + "/v1/health")))
    return worker, collector, api


def browser(services):
    try:
        subprocess.run(  # noqa: S603
            [
                shutil.which("node") or "node",
                "node_modules/@playwright/test/cli.js",
                "test",
                "--config",
                "playwright.live.config.ts",
                "--reporter=list",
            ],
            check=True,
            cwd=ROOT / "apps/web",
            env={
                k: v
                for k, v in os.environ.items()
                if k.startswith(
                    ("B7_", "VITE_OIDC_", "TRACE_TEST_API", "TRACE_LAB_", "TRACE_REGISTERED_")
                )
                or k.upper()
                in (
                    "PATH",
                    "SYSTEMROOT",
                    "WINDIR",
                    "TEMP",
                    "TMP",
                    "USERPROFILE",
                    "LOCALAPPDATA",
                    "APPDATA",
                    "COMSPEC",
                    "PATHEXT",
                    "HOMEDRIVE",
                    "HOMEPATH",
                    "PROCESSOR_ARCHITECTURE",
                )
            },
        )
    except subprocess.CalledProcessError:
        for cid in services:
            print(docker("logs", "--tail", "12", cid)[-1200:])
        raise


def release_record(report, services):
    """Export only verified digest fields and fixed event codes, never raw service logs."""
    values = json.loads(report.read_text(encoding="utf-8"))
    fields = {
        "original_manifest",
        "peer_manifest",
        "replacement_manifest",
        "docx",
        "pdf",
        "provenance",
    }
    if set(values) != fields or not all(re.fullmatch("[a-f0-9]{64}", v) for v in values.values()):
        raise ValueError("Unexpected release evidence")
    if len(set(values.values())) != len(fields):
        raise ValueError("Reused artifact digest")
    images = [docker("inspect", "--format", "{{.Image}}", cid) for cid in services]
    if images[0] != images[2] or not all(re.fullmatch("sha256:[a-f0-9]{64}", v) for v in images):
        raise ValueError("Unexpected service images")
    spec = ROOT / "apps/web/live/registered.spec.ts"
    revision = subprocess.check_output(  # noqa: S603
        [shutil.which("git") or "git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Invalid base revision")
    return {
        "status": "passed",
        "scope": "synthetic registered-worker browser lab",
        "completed_utc": datetime.now(UTC).isoformat(),
        "base_revision": revision,
        "spec_sha256": hashlib.sha256(spec.read_bytes()).hexdigest(),
        "api_and_core": images[0],
        "enclave": images[1],
        "sha256": values,
        "checks": [
            "three_cases_review",
            "unavailable_unscored",
            "pending_drafts_blocked",
            "shared_vpa_database_api_ui",
            "both_endpoint_manifests_verified",
            "supervisor_review",
            "docx_pdf_download_hashes",
            "payment_alert_reload",
            "replacement_manifest_verified",
            "old_payment_edge_retired",
            "connector_rollback",
        ],
    }


if __name__ == "__main__":
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        report = folder / "joined.json"
        if TAG == "b6-local":
            os.environ["TRACE_REGISTERED_SHOTS"] = str(folder / "screens")
        if PRODUCTION:
            os.environ["TRACE_LAB_REPORT"] = str(report)
        services = setup(stack, folder)
        browser(services)
        if PRODUCTION:
            evidence = release_record(report, services)
            if TAG == "b6-local":
                screens = {p.stem: p.read_bytes() for p in (folder / "screens").glob("*.png")}
    if PRODUCTION:
        if TAG == "b6-local":
            from demo_walkthrough import publish

            publish(screens, evidence, ROOT / "docs")
            print("Offline synthetic demo saved", flush=True)
            raise SystemExit(0)
        output = ROOT / "docs/registered_release_evidence.json"
        output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Sanitized registered release evidence saved", flush=True)
