#!/usr/bin/env bash
# Only invoked inside the disposable B1 harness. Never consume operator keys.
set -Eeuo pipefail
umask 077
export LC_ALL=C
[[ $PWD == /work && -f /.dockerenv ]]
reject() {
  if "$@" > /dev/null 2>&1; then echo "Unexpected acceptance: $1" >&2; exit 1; fi
}
case ${1:?} in
sign)
  skopeo --version
  cosign version
  sha256sum "$(command -v cosign)" "$(command -v skopeo)"
  keys=$(mktemp -d)
  export COSIGN_PASSWORD
  COSIGN_PASSWORD=$(python -c 'import secrets; print(secrets.token_hex(32))')
  for role in image release; do
    cosign generate-key-pair --output-key-prefix "$keys/$role"
    cp "$keys/$role.pub" "$role.pub"
  done
  mkdir -p bundle/images bundle/assets
  echo synthetic-only > bundle/assets/fixture.txt
  echo synthetic > bundle/REVISION
  for name in api worker-enclave; do
    tag="rgw:5000/trace/$name:fixture"
    skopeo copy --quiet --format oci --dest-cert-dir /trust --digestfile digest \
      "docker-archive:$name.tar" "docker://$tag"
    ref="${tag%:*}@$(cat digest)"
    digest=${ref##*@sha256:}
    [[ $digest =~ ^[0-9a-f]{64}$ ]]
    cosign sign --yes --tlog-upload=false --key "$keys/image.key" "$ref"
    verify=(cosign verify --offline --insecure-ignore-tlog)
    "${verify[@]}" --key image.pub "$ref" >/dev/null
    reject "${verify[@]}" --key release.pub "$ref"
    echo "Verified $ref and rejected unrelated key"
    skopeo copy --quiet --src-cert-dir /trust --preserve-digests \
      "docker://$ref" "oci:bundle/images/$digest:release"
    echo "$tag $ref" >> bundle/images.lock
  done
  (cd bundle && sha256sum assets/fixture.txt images.lock > SHA256SUMS &&
    find . -type f ! -path ./CHECKSUMS -print0 | sort -z | xargs -0 sha256sum > CHECKSUMS)
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf release.tar bundle
  cosign sign-blob --yes --tlog-upload=false --key "$keys/release.key" \
    --output-signature release.tar.sig release.tar
  ;;
offline)
  [[ $(ls /sys/class/net) == lo ]]
  export COSIGN_PUBLIC_KEY=/work/release.pub TARGET_ARCH=amd64
  bash /checks/verify_offline_bundle.sh release.tar verified
  TARGET_ARCH=arm64 reject bash /checks/verify_offline_bundle.sh release.tar wrong-platform
  reject bash /checks/verify_offline_bundle.sh release.tar verified
  (cd verified/bundle && sha256sum --quiet --strict -c CHECKSUMS)
  [[ ! -e wrong-platform ]]
  echo "Wrong platform and existing destination rejected. Verified contents preserved."
  COSIGN_PUBLIC_KEY=/work/image.pub reject bash /checks/verify_offline_bundle.sh release.tar wrong
  printf X >> release.tar
  reject bash /checks/verify_offline_bundle.sh release.tar changed
  [[ ! -e wrong && ! -e changed ]]
  echo "Offline verification passed. Wrong key and altered archive rejected before extraction."
  ;;
*) exit 2 ;;
esac
