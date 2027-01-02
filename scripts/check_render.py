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


SOURCES = {
    ("trace-core", "trace-policies"): ("policies/authz.rego", "policies/agent_tools.rego"),
    ("trace-core", "trace-realm"): ("deploy/compose/keycloak/trace-realm.json",),
    ("trace-core", "trace-nats"): ("deploy/compose/nats/nats-server.conf",),
    ("trace-enclave", "trace-guard"): ("deploy/compose/mitmproxy/egress_guard.py",),
}


def check_config_maps(index):
    root = Path(__file__).resolve().parents[1]
    for (namespace, name), files in SOURCES.items():
        config = index.get(("ConfigMap", namespace, name), {})
        data = config.get("data", {})
        require(not config.get("binaryData"), f"Unexpected binary configuration in {name}")
        require(set(data) == {Path(f).name for f in files}, f"Unexpected files in {name}")
        for file in files:
            path = root / file
            actual = data[path.name].replace("\r\n", "\n").rstrip("\n")
            require(actual == path.read_text(encoding="utf-8").rstrip("\n"), f"Drift in {file}")


def check_inference(index, profile):
    def container(name):
        return index["Deployment", "trace-core", name]["spec"]["template"]["spec"]["containers"][0]

    model = "Qwen3-32B" if profile == "state" else "Qwen3-14B"
    env = {v["name"]: v.get("value") for v in container("worker-core")["env"]}
    require(
        env.get("TRACE_LLM_MODEL") == model
        and env.get("TRACE_LLM_BACKEND") == "vllm"
        and env.get("TRACE_LLM_BASE_URL") == "http://qwen:8000",
        "Worker model mismatch",
    )
    services = {"qwen": model, "qwen-vl": "Qwen2.5-VL-7B-Instruct", "tei": "bge-m3"}
    if profile == "district" and not any(
        ("Deployment", "trace-core", n) in index for n in services
    ):
        return
    for name, expected in services.items():
        c = container(name)
        args = c["args"]
        flag = "--model-id" if name == "tei" else "--model"
        require(
            args.count(flag) == 1 and args[args.index(flag) + 1] == "/models/" + expected,
            "Nonlocal or wrong model",
        )
        if name != "tei":
            require(
                args.count("--served-model-name") == 1
                and args[args.index("--served-model-name") + 1] == expected,
                "Unexpected served alias",
            )
        settings = {e["name"]: e.get("value") for e in c["env"]}
        require(
            all(
                settings.get(k) == "1"
                for k in (
                    "HF_HUB_OFFLINE",
                    "TRANSFORMERS_OFFLINE",
                    "HF_HUB_DISABLE_TELEMETRY",
                    "VLLM_NO_USAGE_STATS",
                    "HF_DATASETS_OFFLINE",
                )
            ),
            "Offline inference flags missing",
        )
        require(
            any(
                m["mountPath"] == "/models" and m.get("readOnly") is True for m in c["volumeMounts"]
            ),
            "Writable or absent model mount",
        )


def validate(docs, profile, context=None):
    require(profile in ("state", "district", "district-gpu"), "Unknown deployment profile")
    index = {(d["kind"], d["metadata"].get("namespace"), d["metadata"]["name"]): d for d in docs}
    check_inference(index, profile)
    check_config_maps(index)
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
        if profile in ("state", "district-gpu")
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
