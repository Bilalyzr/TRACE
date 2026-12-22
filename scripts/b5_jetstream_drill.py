"""Three local JetStream servers with independent files and no external listeners."""

import asyncio
import json
import os
import secrets
import shutil
import socket
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import nats
from nats.js.api import ConsumerConfig


def addresses():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(6)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [f"127.0.0.1:{sock.getsockname()[1]}" for sock in sockets]


async def drill(root, procs):
    server = shutil.which("nats-server")
    if not server:
        raise RuntimeError("Install nats-server first")
    ports = addresses()
    config = Path("deploy/compose/nats/nats-server.conf").read_text()
    env = dict(os.environ)
    for role in ("ADMIN", "CORE", "ENCLAVE"):
        env[f"NATS_{role}_PASSWORD"] = "T" + secrets.token_hex(20)
    for i in range(3):
        name = f"broker{i}"
        routes = [f"nats://{p}" for p in ports[3:] if p != ports[i + 3]]
        cfg = config.replace("port: 4222", f"listen: {ports[i]}").replace("http_port: 8222", "")
        cfg = cfg.replace('"/data"', f'"{root}/{name}"')
        cfg += (
            f"\nserver_name: {name}\ncluster {{\n name: b5\n listen: {ports[i + 3]}\n"
            f" routes: {json.dumps(routes)}\n}}\n"
        )
        path = root / f"{name}.conf"
        path.write_text(cfg)
        procs[name] = await asyncio.create_subprocess_exec(
            server, "-c", str(path), env=env, stderr=asyncio.subprocess.DEVNULL
        )
    await asyncio.sleep(4)

    async def connect(user, role):
        return await nats.connect(
            ["nats://" + p for p in ports[:3]],
            user=user,
            password=env[f"NATS_{role}_PASSWORD"],
            reconnect_time_wait=0.25,
            max_reconnect_attempts=60,
        )

    admin = await connect("nats_admin", "ADMIN")
    js = admin.jetstream()
    subjects = ["collect.request", "collect.result", "enrich.request", "enrich.result"]
    for subject in subjects:
        await js.add_stream(
            name=subject.upper().replace(".", "_"),
            subjects=[subject],
            num_replicas=3,
            storage="file",
        )
    producer = await connect("core_worker", "CORE")
    reader = await connect("enclave_worker", "ENCLAVE")
    received = asyncio.Queue()
    await reader.jetstream().subscribe(
        "collect.request",
        stream="COLLECT_REQUEST",
        queue="enclave_collect",
        manual_ack=True,
        cb=received.put,
        config=ConsumerConfig(ack_wait=2, num_replicas=3),
    )

    async def publish(n):
        await producer.jetstream().publish(
            "collect.request", str(n).encode(), headers={"Nats-Msg-Id": str(n)}, timeout=1
        )

    for i in range(10):
        await publish(i)
    pending = await asyncio.wait_for(received.get(), 5)
    await pending.in_progress()
    info = await js.stream_info("COLLECT_REQUEST")
    old = info.cluster.leader
    if len(info.cluster.replicas) != 2 or not all(r.current for r in info.cluster.replicas):
        raise RuntimeError("Replicas not current")
    start = time.monotonic()
    procs[old].kill()
    await procs[old].wait()
    while time.monotonic() - start < 30:
        try:
            await publish(10)
            new = (await js.stream_info("COLLECT_REQUEST")).cluster.leader
            if new and new != old:
                break
        except (nats.errors.Error, nats.js.errors.Error):
            pass
        await asyncio.sleep(0.2)
    else:
        raise RuntimeError("No new leader")
    elapsed = time.monotonic() - start
    seen = set()
    while len(seen) < 11:
        msg = await asyncio.wait_for(received.get(), 12)
        await msg.ack_sync(timeout=5)
        seen.add(int(msg.data))
    for subject in subjects:
        info = await js.stream_info(subject.upper().replace(".", "_"))
        if info.config.num_replicas != 3 or not info.cluster.leader:
            raise RuntimeError(subject)
    info = await js.consumer_info("COLLECT_REQUEST", "enclave_collect")
    stream = await js.stream_info("COLLECT_REQUEST")
    if (
        seen != set(range(11))
        or stream.state.messages != 11
        or info.num_ack_pending
        or info.num_pending
    ):
        raise RuntimeError("Unreconciled messages")
    print(
        f"JetStream: {old} -> {new} in {elapsed:.2f}s; 11 unique messages, 0 pending, "
        "in-flight request redelivered"
    )
    for client in (admin, producer, reader):
        await client.close()


async def main():
    procs = {}
    with tempfile.TemporaryDirectory() as directory:
        try:
            await asyncio.wait_for(drill(Path(directory), procs), 75)
        finally:
            for proc in procs.values():
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()


if __name__ == "__main__":
    asyncio.run(main())
