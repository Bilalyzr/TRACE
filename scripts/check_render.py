"""Validate rendered resources locally and optionally against a disposable cluster."""

import shutil
import subprocess
import sys
from pathlib import Path

import yaml


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def references(obj):
    if isinstance(obj, list):
        for item in obj:
            yield from references(item)
    if isinstance(obj, dict):
        for key, value in obj.items():
            if (
                key in ("secretRef", "secretKeyRef", "secret")
                and isinstance(value, dict)
                and "name" in value
            ):
                yield "secret", value["name"]
            if key == "secretName":
                yield "secret", value
            if key == "storageClassName":
                yield "storageclass", value
            if key == "image":
                yield "image", value
            yield from references(value)


def check_state(index, context):
    core = "trace-core"
    pg = index["PostgresCluster", core, "trace-db"]["spec"]
    db = pg["instances"][0]
    require(db["replicas"] == 3, "State requires three database nodes")
    require(
        pg["patroni"]["dynamicConfiguration"]["synchronous_mode_strict"], "Async promotion risk"
    )
    rules = db["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
    require(any(r["topologyKey"] == "topology.kubernetes.io/zone" for r in rules), "PG zone split")
    for name in ("nats", "valkey", "openbao", "prometheus", "loki", "tempo", "temporal-frontend"):
        require(
            not any(
                (kind, core, name) in index for kind in ("Service", "Deployment", "StatefulSet")
            ),
            f"Conflicting service ownership: {name}",
        )
        if context:
            subprocess.run(  # noqa: S603
                [
                    shutil.which("kubectl") or "kubectl",
                    "--context",
                    context,
                    "-n",
                    core,
                    "get",
                    "service",
                    name,
                    "-o",
                    "name",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
    for (kind, ns, name), doc in index.items():
        if kind not in ("Deployment", "StatefulSet"):
            continue
        pod = doc["spec"]["template"]["spec"]
        require(doc["spec"]["replicas"] >= 2, f"Singleton {name}")
        require(("PodDisruptionBudget", ns, name) in index, f"No disruption budget for {name}")
        require(pod["containers"][0].get("readinessProbe"), f"No readiness check for {name}")
        require(
            any(
                c["topologyKey"] == "topology.kubernetes.io/zone"
                and c.get("minDomains", 0) >= 2
                and c["whenUnsatisfiable"] == "DoNotSchedule"
                for c in pod["topologySpreadConstraints"]
            ),
            f"Zone spread missing for {name}",
        )
        require(
            pod["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"],
            f"Host isolation missing for {name}",
        )
    require(
        index["StatefulSet", "trace-enclave", "clamav"]["spec"]["volumeClaimTemplates"],
        "ClamAV needs separate storage",
    )
    grafana = index["Deployment", core, "grafana"]["spec"]["template"]["spec"]["containers"][0]
    require(
        any(
            e["name"] == "GF_DATABASE_TYPE" and e.get("value") == "postgres" for e in grafana["env"]
        ),
        "Grafana shared database required",
    )


def validate(docs, profile, context=None):
    index = {(d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]): d for d in docs}
    require(len(index) == len(docs), "Duplicate resource")
    core, dmz = "trace-core", "trace-enclave"
    require(any(k == "PostgresCluster" and ns == core for k, ns, _ in index), "Missing database")
    pg = index["PostgresCluster", core, "trace-db"]["spec"]
    backrest = pg["backups"]["pgbackrest"]
    repository = backrest["repos"][0]
    require(repository["name"] == "repo1" and repository.get("s3"), "Missing S3 backup repo")
    require(set(repository["schedules"]) >= {"full", "diff"}, "Missing full or differential backup")
    require(
        pg["patroni"]["dynamicConfiguration"]["postgresql"]["parameters"]["archive_timeout"]
        == "300s",
        "WAL archival cadence changed",
    )
    offsite = index["CronJob", core, "offsite"]["spec"]
    require(offsite["concurrencyPolicy"] == "Forbid", "Concurrent offsite backups")
    offsite_pod = offsite["jobTemplate"]["spec"]["template"]["spec"]
    restic = offsite_pod["containers"][0]
    require(
        any(m["mountPath"] == "/backup" and m.get("readOnly") for m in restic["volumeMounts"]),
        "Offsite mirror must be read-only",
    )
    require(
        "restic backup" in restic["args"][0] and "restic check" in restic["args"][0],
        "Offsite snapshot or verification missing",
    )
    runtime = index["RuntimeClass", None, "gvisor"]
    require(runtime["handler"] == "runsc", "Unexpected runtime")
    require(
        runtime["scheduling"]["nodeSelector"].get("trace.runsc") == "verified",
        "Missing node verification",
    )
    for name in ("worker-enclave", "mitmproxy-guard"):
        pod = index["Deployment", dmz, name]["spec"]["template"]["spec"]
        require(pod.get("runtimeClassName") == "gvisor", name)
        require(pod["securityContext"].get("fsGroup") == 1000, f"{name} quarantine group")
        if name == "mitmproxy-guard":
            require(
                pod["containers"][0]["securityContext"].get("runAsUser") == 1000,
                "Proxy must run as its unprivileged quarantine user",
            )
        if profile == "state":
            require(pod["nodeSelector"]["trace.zone"] == "enclave", name)
    require(
        ("Deployment", core, "qwen") in index
        if profile == "state"
        else ("Deployment", core, "qwen") not in index,
        "Incorrect inference profile",
    )
    if profile == "state":
        check_state(index, context)
    checked = set()
    for (kind, ns, name), doc in index.items():
        if kind not in ("Namespace", "RuntimeClass"):
            require(ns in (core, dmz), f"Unexpected namespace for {name}")
        if kind == "Service" and (selector := doc["spec"].get("selector")):
            require(
                any(
                    selector.items() <= d["spec"]["template"]["metadata"]["labels"].items()
                    for (k, n, _), d in index.items()
                    if n == ns and k in ("Deployment", "StatefulSet")
                ),
                f"Unmatched service {name}",
            )
        if context:
            for typ, ref in references(doc):
                if (ns, typ, ref) in checked:
                    continue
                checked.add((ns, typ, ref))
                if typ == "image":
                    cmd = ["skopeo", "inspect", "--raw", "docker://" + ref]
                else:
                    cmd = [
                        shutil.which("kubectl") or "kubectl",
                        "--context",
                        context,
                        "get",
                        typ,
                        ref,
                        "-o",
                        "name",
                    ]
                    if typ == "secret":
                        cmd.extend(["-n", ns])
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)  # noqa: S603
    print(profile, len(index), "resources validated")


if __name__ == "__main__":
    validate([d for d in yaml.safe_load_all(Path(sys.argv[1]).read_text()) if d], *sys.argv[2:])
