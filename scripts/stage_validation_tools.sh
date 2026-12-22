#!/usr/bin/env bash
# Connected Linux amd64 builder only. Independently approve binaries before CI use.
set -euo pipefail
dest=$(realpath -m "${1:?new staging directory}")
mkdir -m700 "$dest"
cd "$dest"
fetch() { curl --retry 2 --max-time 150 -fsSL "$1" -o "$2"; }
helm=helm-v3.17.3-linux-amd64.tar.gz
fetch "https://get.helm.sh/$helm" "$helm"
fetch "https://get.helm.sh/$helm.sha256sum" helm.sum
sha256sum -c helm.sum
tar -xzf "$helm" --strip-components=1 linux-amd64/helm
base=https://github.com/opentofu/opentofu/releases/download/v1.9.1
zip=tofu_1.9.1_linux_amd64.zip
fetch "$base/$zip" "$zip"
fetch "$base/tofu_1.9.1_SHA256SUMS" tofu.sum
grep "  $zip$" tofu.sum | sha256sum -c -
python3 -m zipfile -e "$zip" extracted
install -m755 extracted/tofu tofu
url=https://github.com/open-policy-agent/opa/releases/download/v1.3.0/opa_linux_amd64_static
fetch "$url" opa_linux_amd64_static
fetch "$url.sha256" opa.sum
sha256sum -c opa.sum
install -m755 opa_linux_amd64_static opa
sha256sum helm tofu opa > tools.sha256
