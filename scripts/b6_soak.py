"""Ten packaged JetStream workers on a disposable, guarded synthetic range."""

import asyncio
import json
import math
import os
import secrets
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

COUNT = 10
TARGET = "http://scam-range.test:8099/sites/14-cluster-a"


async def drive():
    import nats

    from trace_domain import CollectRequest, CollectResult
    from trace_evidence import sign_nats_envelope, verify_nats_envelope

    nc = await nats.connect(
        "nats://nats:4222", user="core_worker", password=os.environ["NATS_CORE_PASSWORD"]
    )
    js = nc.jetstream()
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ["B6_CORE"]))
    trusted = set(os.environ["B6_KEYS"].split(","))
    sub = await nc.subscribe("collect.result")
    await nc.flush()
    if sys.argv[1] in ("recover", "limited"):
        limited = sys.argv[1] == "limited"
        for url in (TARGET if limited else TARGET.replace("14-cluster-a", "ca02-08"), TARGET):
            job = CollectRequest.model_validate({"url": url})
            msg = sign_nats_envelope(subject="collect.request", model=job, private_key=key)
            await js.publish("collect.request", msg.model_dump_json().encode())
            result = await sub.next_msg(timeout=90)
            rec = verify_nats_envelope(
                result.data,
                expected_subject="collect.result",
                schema_cls=CollectResult,
                trusted_public_keys_hex=trusted,
            )
            if rec.job_id != job.job_id or str(rec.url) != url or len(trusted) != 1:
                raise RuntimeError("Mismatched recovery result")
            if limited:
                if (
                    rec.success
                    or rec.http_status != 429
                    or rec.failure_code != "F08_HTTP_4XX_FORBIDDEN"
                    or rec.failure_detail != "http_429"
                ):
                    raise RuntimeError(
                        f"Expected rate limit, got {rec.failure_code} {rec.http_status}"
                    )
                limited = False
                await asyncio.sleep(61)
            elif url == TARGET:
                if not (
                    rec.success and rec.http_status == 200 and rec.manifest_sha256 and rec.artefacts
                ):
                    raise RuntimeError("Worker failed after timeout")
            elif (
                rec.success or rec.failure_code != "F04_TIMEOUT" or rec.failure_detail != "timeout"
            ):
                raise RuntimeError(f"Expected timeout, got {rec.failure_code} {rec.http_status}")
        await nc.drain()
        failure = "F08 HTTP 429" if sys.argv[1] == "limited" else "F04_TIMEOUT"
        print(f"Signed {failure} followed by successful capture on same worker")
        return
    pending = {}
    totals = dict.fromkeys(trusted, 0)
    samples = []
    started = time.monotonic()
    # One guarded origin. Let the previous wave leave the rolling minute
    # before dispatching another burst of ten, without changing proxy limits.
    waves = int(os.environ["B6_WAVES"])
    for wave in range(waves):
        if wave:
            await asyncio.sleep(61)
        for _ in range(COUNT):
            job = CollectRequest.model_validate({"url": TARGET})
            msg = sign_nats_envelope(subject="collect.request", model=job, private_key=key)
            pending[job.job_id] = time.monotonic()
            await js.publish("collect.request", msg.model_dump_json().encode())
        while pending:
            timeout = 90 - (time.monotonic() - min(pending.values()))
            if timeout <= 0:
                raise TimeoutError("Capture exceeded 90 seconds")
            result = await sub.next_msg(timeout=timeout)
            rec = verify_nats_envelope(
                result.data,
                expected_subject="collect.result",
                schema_cls=CollectResult,
                trusted_public_keys_hex=trusted,
            )
            elapsed = time.monotonic() - pending.pop(rec.job_id)
            if not (
                rec.success
                and rec.http_status == 200
                and str(rec.url) == TARGET
                and rec.manifest_sha256
                and rec.artefacts
                and elapsed <= 90
            ):
                raise RuntimeError(
                    f"Failed capture: {rec.failure_code} HTTP {rec.http_status} "
                    f"after {len(samples)} successes, {elapsed:.2f}s"
                )
            totals[json.loads(result.data)["public_key_hex"]] += 1
            samples.append(elapsed)
            if len(samples) % 10 == 0:
                print(
                    "completed",
                    len(samples),
                    "signers",
                    sum(bool(v) for v in totals.values()),
                    flush=True,
                )
    await nc.drain()
    print(
        json.dumps(
            {
                "captures": len(samples),
                "seconds": round(time.monotonic() - started, 2),
                "worker_counts": sorted(totals.values()),
                "p95_s": round(sorted(samples)[math.ceil(0.95 * len(samples)) - 1], 3),
                "max_s": round(max(samples), 3),
            }
        ),
        flush=True,
    )
    if len(totals) != COUNT or min(totals.values()) == 0 or sub.pending_msgs:
        raise RuntimeError("Incomplete worker participation or unexpected duplicate results")


def check_guard():
    import httpx

    with httpx.Client(proxy=os.environ["TRACE_MITMPROXY_URL"], trust_env=False) as client:
        url = "http://scam-range.test:8099/healthz"
        for _ in range(121):
            response = client.get(url)
            if response.status_code == 429 and response.text == "Rate limit exceeded":
                break
            response.raise_for_status()
        else:
            raise RuntimeError("Missing synthetic guard response")
        print("HTTP 429 Rate limit exceeded")


def run(*, on_ready=None, recovery=False):
    from b4_recovery_drill import ROOT, Lab, docker, wait
    from registered_lab import env, mount, ready

    tag = "b6-local" if on_ready or recovery else "production-candidate"
    image = f"trace-api:{tag}"
    with ExitStack() as stack:
        core, enclave, origin = (Lab(stack) for _ in range(3))
        for role in ("CORE", "ADMIN", "ENCLAVE"):
            os.environ[f"NATS_{role}_PASSWORD"] = "lab_" + secrets.token_hex(24)
        broker = core.start(
            "nats",
            "nats:2.10-alpine",
            "-c",
            "/broker.conf",
            options=[
                *env("NATS_CORE_PASSWORD", "NATS_ADMIN_PASSWORD", "NATS_ENCLAVE_PASSWORD"),
                *mount(ROOT / "deploy/compose/nats/nats-server.conf", "/broker.conf"),
            ],
        )
        docker("network", "connect", "--alias", "nats", enclave.network, broker)
        docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            core.network,
            *env("NATS_ADMIN_PASSWORD"),
            image,
            "python",
            "-c",
            """import nats,os,asyncio
async def init():
    nc=await nats.connect("nats://nats:4222",user="nats_admin",password=os.environ["NATS_ADMIN_PASSWORD"])
    for subject in ("collect.request","enrich.request","collect.result","enrich.result"):
        await nc.jetstream().add_stream(name=subject.upper().replace(".","_"),subjects=[subject])
    await nc.drain()
asyncio.run(init())""",
        )
        origin.start(
            "scam-range.test",
            "trace-scam-range:latest",
            options=[
                *mount(ROOT / "scam-range/src", "/fixture-src"),
                "-e",
                "PYTHONPATH=/fixture-src",
            ],
        )
        proxy = enclave.start(
            "mitmproxy-guard",
            "mitmproxy/mitmproxy:11.0.0",
            "mitmdump",
            "--listen-port",
            "8888",
            "-s",
            "/guard.py",
            options=[
                "-e",
                "TRACE_SYNTHETIC_RANGE=1",
                *mount(ROOT / "deploy/compose/mitmproxy/egress_guard.py", "/guard.py"),
            ],
        )
        docker("network", "connect", origin.network, proxy)
        key = Ed25519PrivateKey.generate()
        os.environ.update(
            B6_CORE=key.private_bytes_raw().hex(),
            B6_WAVES=str(max(3, int(os.environ.get("B6_WAVES", "5")))),
            TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX=key.public_key().public_bytes_raw().hex(),
            TRACE_NATS_URL="nats://enclave_worker:"
            + os.environ["NATS_ENCLAVE_PASSWORD"]
            + "@nats:4222",
        )
        workers = []
        keys = []
        for i in range(1 if recovery else COUNT):
            signer = Ed25519PrivateKey.generate()
            keys.append(signer.public_key().public_bytes_raw().hex())
            os.environ["TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX"] = signer.private_bytes_raw().hex()
            cid = enclave.start(
                f"enclave-{i}",
                f"trace-worker-enclave:{tag}",
                "python",
                "-m",
                "trace_worker_enclave.worker",
                options=[
                    *env(
                        "TRACE_NATS_URL",
                        "TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX",
                        "TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX",
                    ),
                    *(mount(Path(__file__).resolve(), "/drive.py") if recovery else []),
                    "-e",
                    "TRACE_MITMPROXY_URL=http://mitmproxy-guard:8888",
                    "-e",
                    "TRACE_SYNTHETIC_RANGE=1",
                    "-e",
                    "TRACE_EVIDENCE_DIR=/var/lib/trace/evidence",
                    "--shm-size=512m",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                ],
            )
            wait(
                lambda cid=cid: ready(
                    cid,
                    lambda: docker("exec", cid, "cat", "/tmp/trace-ready") or True,  # noqa: S108
                )
            )
            workers.append(cid)
        os.environ["B6_KEYS"] = ",".join(keys)
        print(len(workers), "subscribers ready", flush=True)
        load = on_ready() if on_ready else None

        def dispatch(mode):
            print(
                docker(
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network",
                    core.network,
                    *env("B6_CORE", "B6_KEYS", "B6_WAVES", "NATS_CORE_PASSWORD"),
                    *mount(Path(__file__).resolve(), "/drive.py"),
                    image,
                    "python",
                    "/drive.py",
                    mode,
                    timeout=int(os.environ["B6_WAVES"]) * 155,
                )
            )

        try:
            dispatch("recover" if recovery else "drive")
            if load is not None and load.done():
                load.result()
                raise RuntimeError("Detail load ended before the capture soak finished")
            if recovery:
                print(docker("exec", workers[0], "python", "/drive.py", "guard"))
                dispatch("limited")
        finally:
            for cid in workers:
                if docker("inspect", "-f", "{{.State.Running}}", cid) != "true":
                    raise RuntimeError("Enclave worker exited")


if __name__ == "__main__":
    if sys.argv[1:] in (["drive"], ["recover"], ["limited"]):
        asyncio.run(drive())
    elif sys.argv[1:] == ["guard"]:
        check_guard()
    else:
        run(recovery=sys.argv[1:] == ["--recovery"])
