"""Windows local synthetic demo. Keep stopped Docker generations for recovery."""

import json
import os
import secrets
import shutil
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

import httpx

os.environ.update(TRACE_PRODUCTION_IMAGES="1", TRACE_REGISTERED_DEMO="1")
from registered_lab import ROOT, Lab, docker, mount, realm, setup, wait

HOME = Path.home() / "AppData/Local/TRACE-Hackathon"
STATE = HOME / "current.json"
URL = "http://127.0.0.1:4197"
ISSUER = "http://127.0.0.1:4198/realms/trace-b7-test"
ROLES = ("analyst_north", "supervisor", "legal_reviewer", "auditor", "config_admin")


class Generation:
    def __init__(self):
        self.services = {}
        self.front = ""

    def lab(self, stack):
        services = self.services

        class PersistentLab(Lab):
            def start(self, alias, image, *args, options=()):
                mounts = {"db": "/var/lib/postgresql/data", "nats": "/data", "valkey": "/data"}
                if alias in mounts:
                    options = [*options, "-v", self.volume(alias) + ":" + mounts[alias]]
                cid = super().start(alias, image, *args, options=options)
                services[alias] = cid
                return cid

        return PersistentLab(stack)

    def accounts(self, folder):
        source = HOME / "identity.json"
        target = folder / "trace-b7-test-realm.json"
        if not source.exists():
            realm(folder, joined=True)
            data = json.loads(target.read_text())
            client = data["clients"][0]
            client.update(webOrigins=[URL], redirectUris=[URL + "/auth/callback"])
            data["users"] = [
                u for u in data["users"] if u["username"] in {"b7-" + r for r in ROLES}
            ]
            source.write_text(json.dumps(data))
        shutil.copyfile(source, target)

    def web(self, stack, folder):
        node = shutil.which("node")
        if not node:
            raise RuntimeError("Node required")
        out = folder / "web"
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "SYSTEMROOT",
                "PATH",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "LOCALAPPDATA",
                "APPDATA",
                "WINDIR",
                "COMSPEC",
                "PATHEXT",
            }
        }
        env.update(VITE_USE_MOCK_API="false", VITE_OIDC_ISSUER=ISSUER)
        subprocess.run(  # noqa: S603
            [node, "node_modules/vite/bin/vite.js", "build", "--outDir", str(out)],
            cwd=ROOT / "apps/web",
            env=env,
            check=True,
        )
        conf = folder / "default.conf"
        conf.write_text("""server {
    listen 8080;
    root /usr/share/nginx/html;
    client_max_body_size 32m;
    resolver 127.0.0.11 valid=5s ipv6=off;
    location /v1/ {
        set $service api;
        proxy_pass http://$service:8000;
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
    location / { try_files $uri /index.html; }
}""")
        cid = docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            self.front,
            "-p",
            "127.0.0.1:4197:8080",
            *mount(conf, "/etc/nginx/conf.d/default.conf"),
            *mount(out, "/usr/share/nginx/html"),
            "nginxinc/nginx-unprivileged:1.27-alpine",
        )
        stack.callback(docker, "rm", "-fv", cid)
        self.services["web"] = cid


def healthy(services):
    states = docker("inspect", "-f", "{{.State.Running}}", *services.values()).splitlines()
    bad = [name for name, state in zip(services, states, strict=True) if state != "true"]
    if bad:
        raise RuntimeError("Stopped: " + ", ".join(bad))
    with httpx.Client(trust_env=False, timeout=4) as client:
        try:
            for path in [
                URL + "/login",
                URL + "/v1/health",
                ISSUER + "/.well-known/openid-configuration",
            ]:
                client.get(path).raise_for_status()
        except httpx.HTTPError as exc:
            raise RuntimeError(str(exc)) from exc
    docker("exec", services["db"], "pg_isready", "-U", "postgres")
    docker(
        "exec",
        services["api"],
        "python",
        "-c",
        """
from trace_evidence.rgw import LockedBucket
b = LockedBucket()
mode = b.client.get_object_lock_configuration(Bucket=b.bucket)["ObjectLockConfiguration"]
if mode["Rule"]["DefaultRetention"]["Mode"] != "COMPLIANCE":
    raise RuntimeError("Object Lock missing")
""",
        timeout=30,
    )
    docker("exec", services["nats"], "wget", "-qO-", "http://127.0.0.1:8222/healthz")
    docker(
        "exec",
        services["temporal"],
        "temporal",
        "operator",
        "cluster",
        "health",
        "--address",
        "temporal:7233",
    )
    for role in ("worker-core", "worker-enclave"):
        docker("exec", services[role], "cat", "/tmp/trace-ready")  # noqa: S108
    return True


def provision():
    folder = HOME / secrets.token_hex(8)
    folder.mkdir()
    gen = Generation()
    with ExitStack() as stack:
        setup(stack, folder, persistent=gen)
        gen.web(stack, folder)
        wait(lambda: healthy(gen.services))
        metadata = folder / "generation.json"
        metadata.write_text(json.dumps(dict(folder=folder.name, services=gen.services)))
        shutil.copyfile(metadata, HOME / "next.json")
        (HOME / "next.json").replace(STATE)
        stack.pop_all()


def resume(services):
    print("Checking saved containers. Storage may take a few minutes to start.", flush=True)
    for name, cid in services.items():
        if docker("inspect", "-f", "{{.State.Running}}", cid) != "true":
            docker("start", cid)
        if name == "db":
            wait(
                lambda cid=cid: docker(
                    "exec", cid, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"
                )
            )
        if name == "rgw":
            print("Waiting for the evidence gateway", flush=True)
            wait(
                lambda cid=cid: docker(
                    "exec",
                    cid,
                    "curl",
                    "-sS",
                    "--max-time",
                    "3",
                    "--cacert",
                    "/tls/ca.pem",
                    "https://127.0.0.1:8443",
                ),
                timeout=300,
            )
        if name == "temporal":
            wait(
                lambda cid=cid: docker(
                    "exec",
                    cid,
                    "temporal",
                    "operator",
                    "cluster",
                    "health",
                    "--address",
                    "temporal:7233",
                ),
                timeout=180,
            )
    wait(lambda: healthy(services))


def main(action):
    if not HOME.exists():
        HOME.mkdir(parents=True)
        subprocess.run(  # noqa: S603
            [
                str(Path(os.environ["SYSTEMROOT"]) / "System32/icacls.exe"),
                str(HOME),
                "/inheritance:r",
                "/grant:r",
                os.environ["USERNAME"] + ":(OI)(CI)F",
            ],
            check=True,
        )
    import msvcrt

    with (HOME / "lock").open("a+b") as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        state = json.loads(STATE.read_text()) if STATE.exists() else {}
        services = state.get("services", {})
        if STATE.exists():
            import re

            if (
                not re.fullmatch("[0-9a-f]{16}", state["folder"])
                or not services
                or not all(re.fullmatch("[0-9a-f]{64}", cid) for cid in services.values())
            ):
                raise SystemExit("Invalid local demo inventory")
            if json.loads((HOME / state["folder"] / "generation.json").read_text()) != state:
                raise SystemExit("Local demo inventory mismatch")
        if action == "start":
            if services:
                resume(services)
            else:
                provision()
        elif not services:
            raise SystemExit("Start the demo first")
        elif action in ("stop", "reset"):
            if (
                action == "reset"
                and input("Archive this synthetic session and start empty? Type RESET: ") != "RESET"
            ):
                return
            docker("stop", services["web"], services["api"])
            docker("stop", services["worker-core"], services["worker-enclave"])
            apps = {"web", "api", "worker-core", "worker-enclave"}
            docker("stop", *(cid for name, cid in services.items() if name not in apps))
            if action == "stop":
                print("Stopped. Data retained.")
                return
            try:
                provision()
            except BaseException:
                resume(services)
                raise
        elif action == "health":
            healthy(services)
            print(
                f"{len(services)} containers running. Web, health API, identity, database, "
                "Object Lock, NATS, Temporal and worker readiness checks passed."
            )
        elif action == "rotate":
            healthy(services)
            (HOME / state["folder"] / "fixture/rotate").write_text("rotated")
            print(
                docker(
                    "exec",
                    services["db"],
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "registered_test",
                    "-c",
                    "UPDATE monitor_job SET next_run_at=now() WHERE enabled",
                )
            )
        else:
            raise SystemExit("Unknown command")
        print("TRACE ready", URL + "/login", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
