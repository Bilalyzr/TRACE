"""Isolated TLS OpenBao Raft leader loss and independent snapshot recovery."""

import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


def poll(check):
    until = time.monotonic() + 40
    while time.monotonic() < until:
        try:
            value = check()
            if value:
                return value
        except (OSError, http.client.HTTPException, RuntimeError):
            pass
        time.sleep(0.25)
    raise RuntimeError("Raft condition timed out")


def drill(root, stack):
    exe = shutil.which("bao")
    openssl = shutil.which("openssl")
    if not exe or not openssl:
        raise RuntimeError("bao and openssl required")
    cert = root / "cert.pem"
    key = root / "key.pem"
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        stderr=subprocess.DEVNULL,
        check=True,
    )
    ctx = ssl.create_default_context(cafile=str(cert))
    with ExitStack() as ports:
        sockets = [ports.enter_context(socket.socket()) for _ in range(8)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        numbers = [s.getsockname()[1] for s in sockets]
    urls = [f"https://127.0.0.1:{n}" for n in numbers]
    procs = {}

    def start(i):
        path = root / f"node{i}"
        path.mkdir()
        config = {
            "api_addr": urls[i],
            "cluster_addr": urls[4 + i],
            "disable_mlock": True,
            "listener": {
                "tcp": {
                    "address": urls[i][8:],
                    "cluster_address": urls[i + 4][8:],
                    "tls_cert_file": str(cert),
                    "tls_key_file": str(key),
                }
            },
            "storage": {"raft": {"path": str(path), "node_id": f"member{i}"}},
        }
        cfg = root / f"{i}.json"
        cfg.write_text(json.dumps(config))
        log = stack.enter_context((root / f"{i}.log").open("wb"))
        proc = subprocess.Popen(  # noqa: S603
            [exe, "server", f"-config={cfg}"],
            stdout=log,
            stderr=log,
            env={"PATH": os.environ["PATH"], "HOME": str(root)},
        )
        procs[i] = proc
        stack.callback(proc.wait, timeout=10)
        stack.callback(proc.terminate)
        poll(lambda: call(i, "sys/init") or True)
        print("Running TLS member", i, flush=True)

    def call(i, route, payload=None, token=None):
        conn = http.client.HTTPSConnection("127.0.0.1", numbers[i], context=ctx, timeout=35)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        body = (
            payload
            if isinstance(payload, bytes) or payload is None
            else json.dumps(payload).encode()
        )
        try:
            conn.request("GET" if payload is None else "POST", "/v1/" + route, body, headers)
            response = conn.getresponse()
            data = response.read()
            if response.status >= 300:
                raise RuntimeError(f"{route}: HTTP {response.status}")
            if route.endswith("/snapshot") and payload is None:
                return data
            return json.loads(data) if data else {}
        finally:
            conn.close()

    def active(i):
        return call(i, "sys/leader").get("is_self")

    def initialize(i):
        start(i)
        auth = call(i, "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        call(i, "sys/unseal", {"key": auth["keys"][0]})
        poll(lambda: active(i))
        return auth["root_token"], auth["keys"][0]

    token, share = initialize(0)
    for i in (1, 2):
        start(i)
        call(
            i,
            "sys/storage/raft/join",
            {"leader_api_addr": urls[0], "leader_ca_cert": cert.read_text()},
        )
        poll(lambda i=i: call(i, "sys/unseal", {"key": share}).get("sealed") is False)

    def voters():
        members = call(0, "sys/storage/raft/configuration", token=token)["data"]["config"][
            "servers"
        ]
        return len(members) == 3 and all(m["voter"] for m in members)

    poll(voters)
    call(0, "sys/mounts/fixture", {"type": "kv"}, token)
    call(0, "fixture/check", {"value": "before"}, token)
    t0 = time.monotonic()
    procs[0].kill()
    procs[0].wait()
    leader = poll(lambda: next((i for i in (1, 2) if active(i)), None))

    def read(i):
        return call(i, "fixture/check", token=token)["data"]["value"]

    if read(leader) != "before":
        raise RuntimeError("Lost pre-election record")
    call(leader, "fixture/check", {"value": "after"}, token)
    elapsed = time.monotonic() - t0
    snapshot = call(leader, "sys/storage/raft/snapshot", token=token)
    other, _ = initialize(3)
    call(3, "sys/storage/raft/snapshot-force", snapshot, other)
    poll(lambda: call(3, "sys/seal-status")["sealed"])
    call(3, "sys/unseal", {"key": share})
    poll(lambda: active(3))
    if read(3) != "after":
        raise RuntimeError("Snapshot restore mismatch")
    print(f"OpenBao: 3 voters, new leader writable in {elapsed:.2f}s; separate restore verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
        drill(Path(directory), resources)
