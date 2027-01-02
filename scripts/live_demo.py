"""Keep the isolated registered lab alive for a manual, synthetic demonstration."""

import os
import shutil
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import httpx

os.environ.update(TRACE_PRODUCTION_IMAGES="1", TRACE_REGISTERED_DEMO="1")
from registered_lab import ROOT, docker, setup

HOME = Path.home() / "AppData/Local/TRACE-Live"
ROLES = ("analyst_north", "supervisor", "legal_reviewer", "auditor", "config_admin")


def run():
    HOME.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        lock = HOME / "running"
        with lock.open("x") as handle:
            handle.write(str(os.getpid()))
        stack.callback(lock.unlink, missing_ok=True)
        for flag in ("stop", "rotate", "rotated", "ready"):
            (HOME / flag).unlink(missing_ok=True)
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        setup(stack, folder)
        node = shutil.which("node")
        if not node:
            raise RuntimeError("Node required")
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "SYSTEMROOT",
                "PATH",
                "USERPROFILE",
                "TEMP",
                "TMP",
                "APPDATA",
                "LOCALAPPDATA",
                "COMSPEC",
                "WINDIR",
                "PATHEXT",
                "VITE_OIDC_ISSUER",
                "TRACE_TEST_API",
            }
        }
        env["VITE_USE_MOCK_API"] = "false"
        vite = [node, "node_modules/vite/bin/vite.js"]
        web = ROOT / "apps/web"
        out = str(folder / "web")
        subprocess.run(  # noqa: S603 - fixed local build arguments
            [*vite, "build", "--outDir", out], cwd=web, env=env, check=True
        )
        server = subprocess.Popen(  # noqa: S603 - fixed loopback preview
            [
                *vite,
                "preview",
                "--outDir",
                out,
                "--strictPort",
                "--host",
                "127.0.0.1",
                "--port",
                "4187",
            ],
            cwd=web,
            env=env,
        )
        stack.callback(server.terminate)
        for _ in range(60):
            time.sleep(1)
            if server.poll() is not None:
                raise RuntimeError("Preview stopped")
            try:
                if httpx.get("http://127.0.0.1:4187/v1/health", trust_env=False).is_success:
                    break
            except httpx.HTTPError:
                pass
        else:
            raise RuntimeError("Preview API unavailable")
        import json

        accounts = HOME / "accounts.json"
        stack.callback(accounts.unlink, missing_ok=True)
        accounts.write_text(
            json.dumps(
                {r: [os.environ[f"B7_{r}_PASSWORD"], os.environ[f"B7_{r}_OTP"]] for r in ROLES}
            )
        )
        ready = HOME / "ready"
        stack.callback(ready.unlink, missing_ok=True)
        ready.write_text(os.environ["VITE_OIDC_ISSUER"])
        print("Live demo ready", flush=True)
        while not (HOME / "stop").exists() and server.poll() is None:
            if (HOME / "rotate").exists():
                Path(os.environ["TRACE_LAB_ROTATION"]).write_text("rotated")
                docker(
                    "exec",
                    os.environ["TRACE_LAB_DB"],
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "registered_test",
                    "-c",
                    "UPDATE monitor_job SET next_run_at=now() WHERE enabled",
                )
                (HOME / "rotate").replace(HOME / "rotated")
            time.sleep(2)


if __name__ == "__main__":
    run()
