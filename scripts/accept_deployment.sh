#!/usr/bin/env bash
# Run on a protected runner with a read-only provider mirror and private contexts.
set -Eeuo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${DISTRICT_CONTEXT:?}" "${STATE_CONTEXT:?}" "${ARTIFACTS:?}" "${TOOL_DIGESTS:?}" "${PROVIDER_MIRROR:?}"
[[ $DISTRICT_CONTEXT != "$STATE_CONTEXT" && -d $ARTIFACTS ]]
sha256sum --strict -c "$TOOL_DIGESTS"
for tool in helm tofu ansible ansible-lint opa python3 tar cosign skopeo kubectl jq nats-server; do
  binary=$(command -v "$tool")
  row=$(sha256sum "$binary")
  grep -Fxq "$row" "$TOOL_DIGESTS" || { echo "Unapproved $tool" >&2; exit 1; }
  printf '%s  %s\n' "${row%% *}" "$tool"
done > "$ARTIFACTS/tools.sha256"
tar --version | grep 'GNU tar'
cosign version
skopeo --version
python3 --version
python3 -c 'import yaml; print(yaml.__version__)'
tofu version
ansible --version
ansible-lint --version
opa version
kubectl version --client
bash scripts/validate_mirror.sh "$PROVIDER_MIRROR"
python3 scripts/test_broker_acl.py
server() { kubectl --context "$1" config view --minify -o jsonpath='{.clusters[0].cluster.server}'; }
district=$(server "$DISTRICT_CONTEXT")
state=$(server "$STATE_CONTEXT")
[[ -n $district && -n $state && $district != "$state" ]]
for profile in district state; do
  context=$STATE_CONTEXT
  args=()
  if [[ $profile == district ]]; then
    context=$DISTRICT_CONTEXT
    args=(-f deploy/helm/trace/district.yaml)
  fi
  file="$ARTIFACTS/$profile.yaml"
  helm template trace deploy/helm/trace "${args[@]}" -f "${SITE_VALUES:?}/$profile.yaml" > "$file"
  python3 scripts/check_render.py "$file" "$profile" "$context"
  kubectl --context "$context" apply --validate=strict --dry-run=server -f "$file" -o name
  sha256sum "$file"
done
