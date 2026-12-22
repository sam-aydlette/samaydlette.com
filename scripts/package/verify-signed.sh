#!/usr/bin/env bash
# Check a file's Sigstore bundle against the workflow identities that may have signed it.
#
#   verify-signed.sh FILE BUNDLE IDENTITY...
#
# Exit 0 when the bundle verifies under one of the identities (data/package/signers.json), 1 when it verifies under
# none, 2 on a usage error. An empty identity is an error, never a wildcard.
set -uo pipefail

[ "$#" -ge 3 ] || { echo "usage: verify-signed.sh FILE BUNDLE IDENTITY..." >&2; exit 2; }
file=$1 bundle=$2
shift 2
issuer="${CERT_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
for id in "$@"; do
  [ -n "$id" ] || { echo "::error::verify-signed: an empty signer identity (fail-closed)" >&2; exit 2; }
done
for id in "$@"; do
  if cosign verify-blob --bundle "$bundle" --certificate-identity "$id" \
      --certificate-oidc-issuer "$issuer" "$file" >/dev/null 2>&1; then
    echo "$(basename "$file") verified (signed by $id)."
    exit 0
  fi
done
echo "::error::$(basename "$file") does not verify under any accepted signer (fail-closed)" >&2
exit 1
