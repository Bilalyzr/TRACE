#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C TZ=UTC
trap 'echo "Bundle build stopped on line $LINENO" >&2' ERR
[[ $# == 2 ]] || { echo "Usage: bash scripts/build_offline_bundle.sh INPUT_DIR OUTPUT.tar" >&2; exit 2; }
src=$(realpath "$1")
out=$(realpath -m "$2")
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
: "${COSIGN_KEY:?}" "${COSIGN_PUBLIC_KEY:?}" "${IMAGE_PUBLIC_KEY:?}" "${TARGET_ARCH:?}"
[[ -z $(git status --porcelain) ]] || { echo "Clean release checkout required" >&2; exit 1; }
epoch=$(git log -1 --format=%ct)
for cmd in python3 cosign skopeo helm sha256sum tar; do command -v "$cmd" >/dev/null; done
[[ ! -e $out && ! -e $out.sig ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
b="$tmp/bundle"
mkdir -p "$b/images"
git archive HEAD deploy scripts docs models/manifest.yaml policies config | tar -xf - -C "$b"
git diff --quiet HEAD -- deploy scripts docs models/manifest.yaml policies config
[[ -z $(git ls-files --others --exclude-standard -- deploy scripts docs policies config) ]]
git rev-parse HEAD > "$b/REVISION"
helm template trace deploy/helm/trace > "$tmp/state.yaml"
helm template trace deploy/helm/trace -f deploy/helm/trace/district.yaml > "$tmp/district.yaml"
helm template trace deploy/helm/trace -f deploy/helm/trace/district.yaml --set global.gpu=true > "$tmp/district-gpu.yaml"
for profile in state district district-gpu; do
  python3 scripts/check_render.py "$tmp/$profile.yaml" "$profile"
done
python3 scripts/check_release_inputs.py "$src" "$tmp/state.yaml" "$tmp/district.yaml" "$tmp/district-gpu.yaml"
(cd "$src" && sha256sum --strict -c SHA256SUMS)
cp -R "$src"/{wheels,assets,weights,images.lock,SHA256SUMS} "$b/"
(cd "$b" && sha256sum --strict -c SHA256SUMS)
while read -r tag ref; do
  digest=$(printf '%s' "$ref" | cut -d: -f2- | awk -F 'sha256:' '{print $NF}')
  cosign verify --key "$IMAGE_PUBLIC_KEY" "$ref" >/dev/null
  [[ $(skopeo inspect --override-os linux --override-arch "$TARGET_ARCH" --format '{{.Os}}/{{.Architecture}}' "docker://$ref") == "linux/$TARGET_ARCH" ]]
  [[ $(skopeo inspect --raw "docker://$tag" | sha256sum | cut -d' ' -f1) == "$digest" ]]
  [[ ! -d "$b/images/$digest" ]] || continue
  skopeo copy --all --preserve-digests "docker://$ref" "oci:$b/images/$digest:release"
  actual=$(skopeo inspect --raw "oci:$b/images/$digest:release" | sha256sum | cut -d' ' -f1)
  [[ $actual == "$digest" ]] || { echo "Digest mismatch for $tag" >&2; exit 1; }
done < "$b/images.lock"
(cd "$b" && find . -type f ! -path ./CHECKSUMS -print0 | sort -z | xargs -0 sha256sum > CHECKSUMS)
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --format=gnu -C "$tmp" -cf "$tmp/release.tar" bundle
cosign sign-blob --yes --tlog-upload=false --key "$COSIGN_KEY" --output-signature "$tmp/release.sig" "$tmp/release.tar"
cosign verify-blob --key "$COSIGN_PUBLIC_KEY" --signature "$tmp/release.sig" --insecure-ignore-tlog "$tmp/release.tar"
mv "$tmp/release.tar" "$out"
mv "$tmp/release.sig" "$out.sig"
