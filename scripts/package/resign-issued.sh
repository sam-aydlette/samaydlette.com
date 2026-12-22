#!/usr/bin/env bash
# One time (SCN-2026-078): sign the issued quarterly reports again with the package build's identity.
#
#   resign-issued.sh INDEX OUT
#
# INDEX is the published index of issued reports, already verified. For every report an issue lists with a signature,
# the published report must match the SHA-256 the index records, and its published signature must verify under the
# package signer or the retired one. A signature by the retired signer is replaced: the new bundle goes to
# OUT/<issue>/ and its SHA-256 into INDEX, which the caller signs. The reports themselves never change. A signature
# already made by the package signer is kept, so the script does nothing once the cutover has shipped, and a run that
# stopped part-way can be repeated. Delete it, and the retired signer, after the cutover.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: resign-issued.sh INDEX OUT" >&2; exit 2; }
index=$1 out=$2
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
origin="${SITE_ORIGIN:-https://samaydlette.com}"
: "${PACKAGE_SIGNER_IDENTITY:?}" "${RETIRED_SIGNER_IDENTITY:?}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rows=$(jq -r '.issues[] | select(.files != null) | .id as $id | .files as $f | $f | keys[] | select(endswith(".bundle"))
              | (rtrimstr(".bundle") + ".json") as $j | [$id, ., $j, $f[$j], $f[.]] | @tsv' "$index")
count=0
while IFS=$'\t' read -r id bundle json want recorded; do
  [ -n "$id" ] || continue
  [[ "$id" =~ ^[0-9]{4}-Q[1-4]$ && "$bundle" =~ ^[a-z0-9.-]+$ && "$want" =~ ^[0-9a-f]{64}$ ]] \
    || { echo "::error::resign-issued: unexpected entry in the index for issue $id (fail-closed)" >&2; exit 1; }
  for f in "$json" "$bundle"; do
    curl -fsS --retry 3 --retry-delay 5 -o "$work/$f" "$origin/.well-known/ocr/$id/$f" </dev/null
  done
  [ "$(sha256sum "$work/$json" | awk '{print $1}')" = "$want" ] \
    || { echo "::error::resign-issued: $id/$json does not match the signed index (fail-closed)" >&2; exit 1; }
  if ! bash "$here/verify-signed.sh" "$work/$json" "$work/$bundle" "$PACKAGE_SIGNER_IDENTITY" >/dev/null 2>&1 </dev/null; then
    bash "$here/verify-signed.sh" "$work/$json" "$work/$bundle" "$RETIRED_SIGNER_IDENTITY" >/dev/null </dev/null
    mkdir -p "$out/$id"
    cosign sign-blob --yes --new-bundle-format --bundle "$out/$id/$bundle" "$work/$json" </dev/null
    cp "$out/$id/$bundle" "$work/$bundle"
    count=$((count + 1))
  fi
  now=$(sha256sum "$work/$bundle" | awk '{print $1}')
  if [ "$now" != "$recorded" ]; then
    jq --indent 2 --arg id "$id" --arg b "$bundle" --arg h "$now" \
      '(.issues[] | select(.id == $id) | .files[$b]) = $h' "$index" > "$work/index.json"
    cp "$work/index.json" "$index"
  fi
done <<< "$rows"
echo "resign-issued: $count signature(s) replaced; every report matches the signed index."
