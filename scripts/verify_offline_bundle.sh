#!/usr/bin/env bash
# Verify on a disconnected host before any installation or registry import.
set -Eeuo pipefail
umask 077
archive=$(realpath "${1:?bundle tar}")
dest=${2:?new extraction directory}
: "${COSIGN_PUBLIC_KEY:?independently trusted public key}"
cosign verify-blob --offline --insecure-ignore-tlog --key "$COSIGN_PUBLIC_KEY" \
  --signature "$archive.sig" "$archive"
[[ ! -e $dest && ! -L $dest ]]
parent=$(realpath "$(dirname -- "$dest")")
stage=$(mktemp -d -- "$parent/.trace-verify.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
python3 "$(dirname "$0")/check_bundle_inventory.py" "$archive" "$stage"
pushd "$stage/bundle" >/dev/null
sha256sum --quiet --strict -c CHECKSUMS
sha256sum --quiet --strict -c SHA256SUMS
arch=${TARGET_ARCH:-$(python3 -c 'import platform; print({"x86_64":"amd64","aarch64":"arm64"}[platform.machine()])')}
while read -r tag ref; do
  digest=${ref##*@sha256:}
  actual=$(skopeo inspect --raw "oci:images/$digest:release" | sha256sum | cut -d' ' -f1)
  [[ $actual == "$digest" ]] || { echo "Invalid image $tag" >&2; exit 1; }
  platform=$(skopeo inspect --override-os linux --override-arch "$arch" --format '{{.Os}}/{{.Architecture}}' "oci:images/$digest:release")
  [[ $platform == "linux/$arch" ]] || { echo "Wrong platform for $tag" >&2; exit 1; }
done < images.lock
popd >/dev/null
mv -T -- "$stage" "$dest"
trap - EXIT
