#!/usr/bin/env bash
# Revalidate from an empty provider cache, without a direct registry fallback.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export TF_DATA_DIR="$tmp/data" TF_CLI_CONFIG_FILE="$tmp/mirror.tfrc" CHECKPOINT_DISABLE=1
unset TF_PLUGIN_CACHE_DIR
mirror=$(realpath -e "${1:?provider mirror directory}")
[[ $mirror =~ ^/[a-zA-Z0-9_./-]+$ ]]
cat > "$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  filesystem_mirror {
    path = "$mirror"
  }
}
EOF
bash scripts/validate_deployment.sh
