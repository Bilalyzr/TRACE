#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
chart=deploy/helm/trace
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
helm version --short | grep '^v3\.'
python3 -c 'import sys,yaml; sys.exit(sys.version_info[:2] != (3,12))'
opa test policies/ | tee "$tmp/opa.log"
grep -q '^PASS: [1-9]' "$tmp/opa.log"
for profile in state district district-gpu; do
  args=()
  if [[ $profile == district* ]]; then args=(-f "$chart/district.yaml"); fi
  if [[ $profile == district-gpu ]]; then args+=(--set global.gpu=true); fi
  helm lint "$chart" "${args[@]}"
  helm template trace "$chart" "${args[@]}" > "$tmp/$profile.yaml"
  python3 scripts/check_render.py "$tmp/$profile.yaml" "$profile"
done
tofu -chdir=deploy/tofu init -backend=false -input=false -lockfile=readonly
tofu -chdir=deploy/tofu validate
ansible-lint --offline deploy/ansible/district.yml
cmp deploy/compose/nats/nats-server.conf "$chart/charts/trace-core/files/nats-server.conf"
cmp deploy/compose/keycloak/trace-realm.json "$chart/charts/trace-core/files/trace-realm.json"
for file in scripts/*.sh deploy/compose/nats/init-streams.sh; do
  bash -n "$file"
done
cmp policies/authz.rego "$chart/charts/trace-core/files/authz.rego"
cmp policies/agent_tools.rego "$chart/charts/trace-core/files/agent_tools.rego"
cmp deploy/compose/mitmproxy/egress_guard.py "$chart/charts/trace-enclave/files/egress_guard.py"
