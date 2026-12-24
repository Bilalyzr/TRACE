"""Disposable Windows loopback lab. Uses synthetic signed captures, never real complaint data."""

# ruff: noqa: S603 -- binaries supplied by the operator in explicit lab directories
import asyncio
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(number):
    for _ in range(120):
        try:
            with socket.create_connection(("127.0.0.1", number), timeout=0.5):
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"Lab service unavailable on {number}")


def main():
    tools = Path(os.environ["B6_LAB_TOOLS"])
    pg = Path(os.environ["B6_PG_BIN"])
    pgport, nport, tport = port(), port(), port()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        tmp = Path(tmp)

        def launch(*args):
            log = stack.enter_context((tmp / (Path(args[0]).stem + ".log")).open("w"))
            proc = subprocess.Popen(
                args,
                stdout=log,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            stack.callback(proc.wait, timeout=10)
            stack.callback(proc.terminate)

        password = "T" + secrets.token_hex(20)
        (tmp / "pw").write_text(password)
        subprocess.run(  # nosemgrep  # local operator lab dir
            [
                pg / "initdb.exe",
                "-D",
                tmp / "db",
                "-U",
                "lab",
                "--auth=scram-sha-256",
                "--pwfile",
                tmp / "pw",
                "-E",
                "UTF8",
                "--locale=C",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        os.environ.update(
            TRACE_SYNTHETIC_RANGE="1",
            PGPASSWORD=password,
            TRACE_PII_ENCRYPTION_KEY=secrets.token_hex(32),
            TRACE_AUDIT_WRITER_PASSWORD=secrets.token_hex(24),
            TRACE_EVIDENCE_BACKEND="local",
            TRACE_EVIDENCE_DIR=str(tmp / "evidence"),
            TRACE_OPENBAO_TOKEN="",
            TRACE_TSA_URL="",
        )
        subprocess.run(  # nosemgrep  # local operator lab dir
            [
                pg / "pg_ctl.exe",
                "-D",
                tmp / "db",
                "-l",
                tmp / "pg.log",
                "-o",
                f"-h 127.0.0.1 -p {pgport}",
                "-w",
                "start",
            ],
            check=True,
        )
        stack.callback(
            subprocess.run,
            [pg / "pg_ctl.exe", "-D", tmp / "db", "-m", "fast", "-w", "stop"],
            check=True,
        )
        subprocess.run(  # nosemgrep  # local operator lab dir
            [
                pg / "createdb.exe",
                "-h",
                "127.0.0.1",
                "-p",
                str(pgport),
                "-U",
                "lab",
                "trace_b6_test",
            ],
            check=True,
        )
        url = f"postgresql+asyncpg://lab:{password}@127.0.0.1:{pgport}/trace_b6_test"
        os.environ.update(TRACE_DATABASE_URL=url, TRACE_AUDIT_DATABASE_URL=url)
        config = (
            (ROOT / "deploy/compose/nats/nats-server.conf")
            .read_text()
            .replace("port: 4222", f"listen: 127.0.0.1:{nport}")
            .replace("http_port: 8222", "")
            .replace('"/data"', f'"{tmp.as_posix()}/js"')
        )
        (tmp / "broker.conf").write_text(config)
        for role in ("ADMIN", "CORE", "ENCLAVE"):
            os.environ[f"NATS_{role}_PASSWORD"] = "T" + secrets.token_hex(20)
        launch(next(tools.rglob("nats-server.exe")), "-c", tmp / "broker.conf")
        launch(
            tools / "temporal.exe",
            "server",
            "start-dev",
            "--ip",
            "127.0.0.1",
            "--port",
            str(tport),
            "--headless",
            "--db-filename",
            tmp / "dev.db",
        )
        wait_for(nport)
        wait_for(tport)
        from b6_scenario import run

        asyncio.run(run(url, nport, tport))


if __name__ == "__main__":
    main()
