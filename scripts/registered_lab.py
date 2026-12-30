"""Offline browser acceptance with registered Temporal and enclave workers."""

import os
import secrets
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

import httpx
from b4_recovery_drill import ROOT, Lab, docker, wait
from b4_rgw_drill import provision
from b7_live import realm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

API = "trace-api:latest"
ENCLAVE = "trace-worker-enclave:latest"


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


def setup(stack, folder):
    core = Lab(stack)
    enclave = Lab(stack)
    front = docker("network", "create", core.name + "-ui")
    stack.callback(docker, "network", "rm", front)

    # Only the browser-facing services publish ephemeral loopback ports.
    def publish(alias, number, image, *args, options=()):
        cid = docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            front,
            "-p",
            f"127.0.0.1::{number}",
            *options,
            image,
            *args,
        )
        stack.callback(docker, "rm", "-fv", cid)
        docker("network", "connect", "--alias", alias, core.network, cid)
        return cid, port(cid, number)

    realm_dir = folder / "realm"
    realm_dir.mkdir()
    realm(realm_dir, joined=True)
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
        os.environ[f"NATS_{role}_PASSWORD"] = secrets.token_hex(24)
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
    print("Provisioning single-host Ceph Object Lock", flush=True)
    _, rgw, ca, storage_keys = provision(core, stack)
    docker("network", "connect", "--alias", "rgw", enclave.network, rgw)
    storage = [*env(*storage_keys), *mount(ca, "/tls/ca.pem")]
    common = [
        *storage,
        *env("TRACE_SYNTHETIC_RANGE"),
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        *mount(ROOT / "libs", "/workspace/libs"),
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
        *mount(ROOT / "apps/api", "/workspace/apps/api"),
        *mount(ROOT / "apps/worker-core", "/workspace/apps/worker-core"),
        *mount(ROOT / "config", "/workspace/config"),
    ]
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
    collector = enclave.start(
        "worker-enclave",
        ENCLAVE,
        "python",
        "-m",
        "trace_worker_enclave.worker",
        options=[
            *common,
            *env(
                "TRACE_NATS_URL",
                "TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX",
                "TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX",
            ),
            *mount(ROOT / "apps/worker-enclave", "/workspace/apps/worker-enclave"),
            "-v",
            sdk + ":/sdk:ro",
            "-e",
            "PYTHONPATH=/sdk:/workspace/apps/worker-enclave/src",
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
    worker = core.start(
        "worker-core",
        API,
        "python",
        "-m",
        "trace_worker_core.workflows.worker",
        options=[
            *app,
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
            *mount(directory, "/lab/addressees.yaml"),
            "-e",
            "TRACE_ADDRESSEES_PATH=/lab/addressees.yaml",
        ],
    )
    for cid in (worker, collector):
        wait(
            lambda cid=cid: ready(
                cid, lambda: docker("exec", cid, "cat", "/tmp/trace-ready") or True  # noqa: S108
            )
        )
    print("Registered workers ready", flush=True)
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


if __name__ == "__main__":
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        services = setup(stack, folder)
        browser(services)
