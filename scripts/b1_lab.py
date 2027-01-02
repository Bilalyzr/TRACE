"""B1 disposable Linux image, signing and offline checks. Never publish to a site."""

import argparse
import json
import secrets
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from b4_rgw_drill import certificate

ROOT = Path(__file__).resolve().parent
TOOLS = "trace-b1-lab:local"
REGISTRY = "registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
DOCKER = shutil.which("docker") or "docker"
PROBE = """
import os, socket, sys
from trace_connectors import discover_connectors
if not __debug__:
    raise RuntimeError("Runtime probes require assertions")
assert os.getuid() == 1000
assert os.statvfs('/').f_flag & os.ST_RDONLY
assert {name for _,name in socket.if_nameindex()} == {'lo'}
status=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
assert all(int(status[k],16)==0 for k in ('CapEff','CapPrm','CapBnd'))
assert int(status['NoNewPrivs']) == 1 and int(status['Seccomp']) == 2
assert not os.path.exists('/var/run/docker.sock')
assert not any(c.is_enabled() for k,c in discover_connectors().items() if k.startswith('mock_'))
if sys.argv[1]=='api':
    import trace_api.main
else:
    import trace_worker_enclave.worker
"""


def docker(*args):
    return subprocess.check_output([DOCKER, *args], text=True, timeout=300).strip()  # noqa: S603


def save(image, volume, name):
    # Pipe binary data directly between Docker clients, including on Windows.
    with subprocess.Popen([DOCKER, "image", "save", image], stdout=subprocess.PIPE) as source:  # noqa: S603
        subprocess.run(  # noqa: S603
            [
                DOCKER,
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "-i",
                "-v",
                volume + ":/work",
                TOOLS,
                "sh",
                "-ec",
                f"cat > /work/{name}.tar",
            ],
            stdin=source.stdout,
            check=True,
            timeout=900,
        )
        if source.wait(timeout=60):
            raise RuntimeError("Image export failed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--synthetic", action="store_true", help="Permit a partial runc lab result")
    parser.add_argument("--demo-images", action="store_true", help="Probe local B6 images only")
    args = parser.parse_args()
    if args.demo_images and not args.synthetic:
        parser.error("--demo-images requires --synthetic")
    runtimes = docker("info", "--format", "{{range $k,$v := .Runtimes}}{{$k}} {{end}}").split()
    if "runsc" not in runtimes and not args.synthetic:
        raise SystemExit("BLOCKED: runsc is required for enclave acceptance")
    with ExitStack() as clean:
        prefix = "trace-b1-" + secrets.token_hex(6)
        work = docker("volume", "create", prefix)
        clean.callback(docker, "volume", "rm", work)
        for name in ("api", "worker-enclave"):
            runtime = "runsc" if name == "worker-enclave" and "runsc" in runtimes else "runc"
            tag = f"trace-{name}:" + ("b6-local" if args.demo_images else "production-candidate")
            info = json.loads(docker("image", "inspect", tag))[0]
            if (info["Os"], info["Architecture"]) != ("linux", "amd64"):
                raise SystemExit("This fixture requires linux/amd64 images")
            docker(
                "run",
                "--pull=never",
                "--rm",
                "--network",
                "none",
                "--runtime",
                runtime,
                "--read-only",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=64m",  # noqa: S108
                "--security-opt",
                "no-new-privileges",
                "--cap-drop",
                "ALL",
                "--pids-limit",
                "128",
                info["Id"],
                "python",
                "-B",
                "-c",
                PROBE,
                name,
            )
            print(name, info["Id"], runtime, "isolation controls passed", flush=True)
            save(info["Id"], work, name)
        network = docker("network", "create", "--internal", prefix)
        clean.callback(docker, "network", "rm", network)
        tls = Path(clean.enter_context(tempfile.TemporaryDirectory()))
        ca = certificate(tls)
        registry = docker(
            "run",
            "--pull=never",
            "--network",
            network,
            "--network-alias",
            "rgw",
            "-v",
            str(tls) + ":/tls:ro",
            "-e",
            "REGISTRY_HTTP_TLS_CERTIFICATE=/tls/ca.pem",
            "-e",
            "REGISTRY_HTTP_TLS_KEY=/tls/server.pem",
            "-d",
            REGISTRY,
        )
        clean.callback(docker, "rm", "-fv", registry)
        for stage, net in (("sign", network), ("offline", "none")):
            print("Starting", stage, flush=True)
            subprocess.run(  # noqa: S603
                [
                    DOCKER,
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network",
                    net,
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "-v",
                    work + ":/work",
                    "-v",
                    str(ca) + ":/trust/ca.crt:ro",
                    "-e",
                    "SSL_CERT_FILE=/trust/ca.crt",
                    "-v",
                    str(ROOT) + ":/checks:ro",
                    "-w",
                    "/work",
                    TOOLS,
                    "bash",
                    "/checks/b1_fixture.sh",
                    stage,
                ],
                check=True,
                timeout=1200,
            )
    if "runsc" not in runtimes:
        print("PARTIAL: synthetic runc controls passed. Required runsc gate remains blocked.")


if __name__ == "__main__":
    main()
