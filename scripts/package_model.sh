#!/usr/bin/env bash
# Package approved files without writing a digest back into the manifest.
set -Eeuo pipefail
umask 077
export LC_ALL=C TZ=UTC
src=$(realpath "${1:?approved model directory}")
name=$(basename "$src")
out=$(realpath -e "${2:?existing external weights directory}")/$name.tar
[[ -d $src && $name =~ ^[[:alnum:]_-][[:alnum:]_.-]*$ && $out != "$src/"* && ! -e $out ]]
[[ -z $(find "$src" ! -type f ! -type d -print -quit) ]]
tmp=$(mktemp "$(dirname "$out")/.model.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu \
  --mode='a=rX,u+w,a-x,a+X' --hard-dereference -C "$(dirname "$src")" -cf "$tmp" "$name"
ln "$tmp" "$out"
sha256sum "$out"
