#!/usr/bin/env bash
# Revalidate from an empty provider cache, without a direct registry fallback.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export TF_DATA_DIR="$tmp/data" TF_CLI_CONFIG_FILE="$tmp/mirror.tfrc" CHECKPOINT_DISABLE=1
unset TF_PLUGIN_CACHE_DIR TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_validate
mirror=$(realpath -e "${1:?provider mirror directory}")
[[ $mirror =~ ^/[a-zA-Z0-9_./-]+$ ]]
python3 scripts/check_provider_mirror.py "$mirror" > "$tmp/provider.json"
cat > "$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  filesystem_mirror {
    path = "$mirror"
  }
}
EOF
bash scripts/validate_deployment.sh
python3 scripts/check_provider_mirror.py "$mirror" | cmp - "$tmp/provider.json"
if [[ -n ${ARTIFACTS:-} ]]; then cp "$tmp/provider.json" "$ARTIFACTS/provider.json"; fi
