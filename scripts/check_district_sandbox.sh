#!/usr/bin/env bash
# Inspect an already-running disposable trace-demo project only.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
: "${DEMO_ENV:?}" "${PROBE_IMAGE:?}"
[[ $PROBE_IMAGE =~ @sha256:[0-9a-f]{64}$ ]]
dc() { docker compose -p trace-demo --env-file "$DEMO_ENV" -f deploy/compose/docker-compose.yml "$@"; }
dc config -q
docker info --format '{{json .Runtimes}}' | jq -e 'has("runsc")'
docker run --rm --pull=never --network none --runtime=runsc "$PROBE_IMAGE" /bin/true
for app in worker-enclave mitmproxy-guard; do
  docker inspect "$(dc ps -q "$app")" --format '{{.HostConfig.Runtime}} {{.State.Running}}' | grep -Fx 'runsc true'
done
dc exec -T worker-enclave python - <<'PY'
import socket
import httpx
for host, port in [("scam-range",8099), ("postgres",5432), ("api",8000), ("169.254.169.254",80), ("192.0.2.1",443)]:
    try:
        with socket.create_connection((host, port), timeout=3):
            raise SystemExit(f"Unexpected direct access to {host}")
    except OSError:
        pass
with httpx.Client(proxy="http://mitmproxy-guard:8888", trust_env=False) as client:
    url = "http://scam-range:8099/healthz"
    client.get(url).raise_for_status()
    for response in (client.post(url, data={"test":"synthetic"}), client.request("GET", url, content=b"test")):
        if response.status_code != 403 or "TRACE_EGRESS_GUARD_BLOCKED" not in response.text:
            raise SystemExit("Proxy denial missing")
PY
dc exec -T worker-enclave pytest -q --tb=short tests/test_scam_range_gate.py
