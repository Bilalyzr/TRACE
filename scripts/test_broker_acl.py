"""Run against an ephemeral loopback-only NATS server, never a configured site."""

import asyncio
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

import nats


async def exercise(url, passwords):
    errors = asyncio.Queue()
    clients = []
    try:
        for user, password in passwords.items():
            clients.append(
                await nats.connect(url, user=user, password=password, error_cb=errors.put)
            )
        admin, core, enclave = clients
        for kind in ("collect", "enrich"):
            for direction in ("request", "result"):
                await admin.jetstream().add_stream(
                    name=f"{kind}_{direction}".upper(), subjects=[f"{kind}.{direction}"]
                )
            received = asyncio.Queue()
            await enclave.jetstream().subscribe(
                f"{kind}.request",
                stream=f"{kind.upper()}_REQUEST",
                queue=f"enclave_{kind}",
                cb=received.put,
                manual_ack=True,
            )
            await core.jetstream().publish(f"{kind}.request", b"synthetic")
            msg = await asyncio.wait_for(received.get(), 3)
            await msg.ack()
            await enclave.jetstream().publish(f"{kind}.result", msg.data)
        for client in clients:
            await client.flush()
        if not errors.empty():
            raise RuntimeError(str(await errors.get()))
        for client, subject in [
            (enclave, "collect.request"),
            (core, "enrich.result"),
            (enclave, "$JS.API.STREAM.DELETE.UNUSED"),
        ]:
            await client.publish(subject, b"denial-probe")
            await client.flush()
            error = str(await asyncio.wait_for(errors.get(), 3)).lower()
            if "permissions violation" not in error or subject.lower() not in error:
                raise RuntimeError(error)
        print("Both message flows passed and all three unauthorized publishes were denied")
    finally:
        for client in clients:
            await client.close()


async def main():
    server = shutil.which("nats-server")
    if not server:
        raise SystemExit("nats-server required")
    passwords = {
        key: "T" + secrets.token_hex(24) for key in ("nats_admin", "core_worker", "enclave_worker")
    }
    env = dict(os.environ)
    for role, password in zip(("ADMIN", "CORE", "ENCLAVE"), passwords.values(), strict=True):
        env[f"NATS_{role}_PASSWORD"] = password
    with tempfile.TemporaryDirectory() as directory:
        config = Path("deploy/compose/nats/nats-server.conf").read_text()
        config = config.replace("port: 4222", "listen: 127.0.0.1:-1").replace("http_port: 8222", "")
        config = config.replace('"/data"', f'"{directory}"')
        path = Path(directory) / "test.conf"
        path.write_text(config)
        proc = await asyncio.create_subprocess_exec(
            server, "-c", str(path), stderr=subprocess.PIPE, env=env
        )
        try:
            while line := await asyncio.wait_for(proc.stderr.readline(), 5):
                if b"Listening for client connections on" in line:
                    await exercise("nats://" + line.decode().split()[-1], passwords)
                    return
                if b"nats-server:" in line:
                    raise RuntimeError("NATS rejected test configuration")
            raise RuntimeError("NATS failed to start")
        finally:
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()


if __name__ == "__main__":
    asyncio.run(main())
