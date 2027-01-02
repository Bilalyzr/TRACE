"""Measure HTTP detail requests on the disposable benchmark corpus."""

import json
import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

LOCUST = "locustio/locust@sha256:18d078eb89d3f10124fb79db018c0f58a081a55af7790e2cfc484ab649c4323c"


def run_latency(stack, docker, pg, network, image, env, *, combined=False):
    if not env["TRACE_DATABASE_URL"].endswith("/trace_b7_test"):
        raise RuntimeError("Disposable benchmark database required")
    ids = docker(
        "exec",
        pg,
        "psql",
        "-U",
        "postgres",
        "-d",
        "trace_b7_test",
        "-Atc",
        "SELECT DISTINCT indicator_id FROM mention WHERE NOT is_victim_pii "
        "AND mention_role != 'victim' ORDER BY indicator_id LIMIT 100",
    ).splitlines()
    if len(ids) != 100:
        raise RuntimeError("Insufficient benchmark corpus")
    folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public.update(kid="b6", alg="RS256", use="sig")
    (folder / "jwks.json").write_text(json.dumps({"keys": [public]}))
    issuer = "http://issuer:8080/realms/b6"
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "b6-analyst",
            "preferred_username": "synthetic.analyst",
            "iss": issuer,
            "iat": now,
            "exp": now + (1200 if combined else 600),
            "auth_time": now,
            "realm_access": {"roles": ["analyst"]},
            "unit": "hq",
            "district": "statewide",
        },
        key,
        algorithm="RS256",
        headers={"kid": "b6"},
    )
    common = ["run", "--pull=never", "--network", network]
    server = docker(
        *common,
        "-d",
        "--network-alias",
        "issuer",
        "-v",
        str(folder) + ":/public:ro",
        image,
        "python",
        "-m",
        "http.server",
        "8080",
        "--directory",
        "/public",
    )
    stack.callback(docker, "rm", "-fv", server)
    # The pytest setup must use NullPool across event loops. The HTTP service must not.
    env.pop("TRACE_RUN_INTEGRATION_TESTS", None)
    os.environ.update(
        env, TRACE_OIDC_ISSUER=issuer, TRACE_OIDC_JWKS_URL="http://issuer:8080/jwks.json"
    )
    api = docker(
        *common,
        "-d",
        "--network-alias",
        "api",
        *[v for k in (*env, "TRACE_OIDC_ISSUER", "TRACE_OIDC_JWKS_URL") for v in ("-e", k)],
        image,
        "uvicorn",
        "trace_api.main:app",
        "--workers",
        "4",
        "--host",
        "0.0.0.0",  # noqa: S104 - isolated internal Docker network
        "--port",
        "8000",
        "--no-access-log",
    )
    stack.callback(docker, "rm", "-fv", api)
    docker(
        "exec",
        api,
        "python",
        "-c",
        """import time,httpx
from trace_api.db.session import get_app_engine
from sqlalchemy.pool import NullPool
assert not isinstance(get_app_engine().pool, NullPool)
for _ in range(90):
    try:
        if httpx.get('http://127.0.0.1:8000/v1/health').is_success: break
    except httpx.HTTPError: pass
    time.sleep(1)
else: raise SystemExit('API readiness timeout')""",
    )
    profile = Path(__file__).resolve().parents[1] / "tests/load/b6_detail.py"
    if combined:
        from b6_soak import run

        with ThreadPoolExecutor(max_workers=1) as executor:
            load = None

            def start_load():
                nonlocal load
                load = executor.submit(measure, common, profile, token, ids, 420)
                time.sleep(8)
                if load.done():
                    load.result()
                    raise RuntimeError("Load ended before capture")
                return load

            run(on_ready=start_load)
            if load is None:
                raise RuntimeError("Concurrent load did not start")
            load.result()
    else:
        measure(common, profile, token, ids, 60)


def measure(common, profile, token, ids, seconds):
    subprocess.run(  # noqa: S603
        [
            shutil.which("docker") or "docker",
            *common,
            "--rm",
            "-e",
            "B6_TOKEN",
            "-e",
            "B6_IDS",
            "-v",
            str(profile) + ":/load.py:ro",
            LOCUST,
            "-f",
            "/load.py",
            "--host",
            "http://api:8000",
            "--headless",
            "--only-summary",
            "--users",
            "20",
            "--spawn-rate",
            "5",
            "--run-time",
            f"{seconds}s",
            "--stop-timeout",
            "10",
        ],
        env={**os.environ, "B6_TOKEN": token, "B6_IDS": ",".join(ids)},
        check=True,
        timeout=seconds + 100,
    )
