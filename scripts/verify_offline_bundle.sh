#!/usr/bin/env bash
# Verify on a disconnected host before any installation or registry import.
set -Eeuo pipefail
umask 077
archive=$(realpath "${1:?bundle tar}")
dest=${2:?new extraction directory}
: "${COSIGN_PUBLIC_KEY:?independently trusted public key}"
cosign verify-blob --insecure-ignore-tlog --key "$COSIGN_PUBLIC_KEY" \
  --signature "$archive.sig" "$archive"
mkdir -m700 "$dest"
tar --no-same-owner --no-same-permissions -xf "$archive" -C "$dest"
cd "$dest/bundle"
sha256sum --strict -c CHECKSUMS
sha256sum --strict -c SHA256SUMS
while read -r tag ref; do
  digest=${ref##*@sha256:}
  actual=$(skopeo inspect --raw "oci:images/$digest:release" | sha256sum | cut -d' ' -f1)
  [[ $actual == "$digest" ]] || { echo "Invalid image $tag" >&2; exit 1; }
done < images.lock
