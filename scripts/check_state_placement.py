"""Read-only placement gate for a fully recovered state deployment."""

import argparse
import json
import shutil
import subprocess

CORE = [
    "api",
    "worker-core",
    "opa",
    "keycloak",
    "qwen",
    "qwen-vl",
    "tei",
    "otel",
    "grafana",
    "langfuse",
]
ENCLAVE = ["worker-enclave", "mitmproxy-guard", "clamav"]
PG = "postgres-operator.crunchydata.com/"


def check(nodes, pods, required):
    placement = {name: set() for name in required}
    for pod in pods:
        meta = pod["metadata"]
        labels = meta.get("labels", {})
        name = labels.get("app")
        if labels.get(PG + "cluster") == "trace-db" and labels.get(PG + "instance-set") == "data":
            name = "trace-db"
        if name not in placement or meta.get("deletionTimestamp"):
            continue
        conditions = pod.get("status", {}).get("conditions", [])
        if any(c["type"] == "Ready" and c["status"] == "True" for c in conditions):
            zone = nodes.get(pod["spec"].get("nodeName"))
            if zone:
                placement[name].add(zone)
    for name, zones in placement.items():
        needed = 3 if name == "trace-db" else 2
        if len(zones) < needed:
            raise ValueError(f"{name} needs {needed} ready zones, found {sorted(zones)}")
        print(name, sorted(zones))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    args = parser.parse_args()
    binary = shutil.which("kubectl")
    if not binary or not args.context.strip():
        parser.error("kubectl and an explicit staging context are required")

    def get(*resource):
        cmd = [binary, "--context", args.context, "get", *resource, "-o", "json"]
        return json.loads(subprocess.check_output(cmd, timeout=30))["items"]  # noqa: S603

    nodes = {
        n["metadata"]["name"]: n["metadata"]["labels"].get("topology.kubernetes.io/zone")
        for n in get("nodes")
    }
    check(nodes, get("pods", "-n", "trace-core"), [*CORE, "trace-db"])
    check(nodes, get("pods", "-n", "trace-enclave"), ENCLAVE)


if __name__ == "__main__":
    main()
