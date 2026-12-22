#!/usr/bin/env bash
# Read-only inspection after a site operator has installed and probed containerd.
set -Eeuo pipefail
: "${TEST_CONTEXT:?}" "${PROFILE:?}"
[[ $PROFILE == district || $PROFILE == state ]]
k() { kubectl --context "$TEST_CONTEXT" "$@"; }
k get runtimeclass gvisor -o json | jq -e '.handler=="runsc" and .scheduling.nodeSelector["trace.runsc"]=="verified"'
nodes=$(k get nodes -l trace.runsc=verified -o json)
jq -e --arg profile "$PROFILE" '
  (.items|length)>0 and all(.items[];
    any(.status.conditions[]; .type=="Ready" and .status=="True") and
    ($profile=="district" or (.metadata.labels["trace.zone"]=="enclave" and
    any(.spec.taints[]; .key=="trace.zone" and .value=="enclave" and .effect=="NoSchedule"))))' <<< "$nodes"
for app in worker-enclave mitmproxy-guard; do
  k -n trace-enclave rollout status "deployment/$app" --timeout=120s
  k -n trace-enclave get pods -l "app=$app" -o json |
    jq -er --argjson approved "$(jq '[.items[].metadata.name]' <<< "$nodes")" '
      if (.items|length)>0 and all(.items[];
        .spec.runtimeClassName=="gvisor" and (.spec.nodeName as $n | $approved | index($n)!=null)
        and .status.phase=="Running" and any(.status.conditions[]; .type=="Ready" and .status=="True"))
      then .items[] | [.metadata.uid,.spec.nodeName,.spec.runtimeClassName] | @tsv
      else error("Missing or unsandboxed workload") end'
done
