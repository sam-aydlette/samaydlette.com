#!/usr/bin/env bash
# Take the package from the directory it was downloaded to, as data (SCN-2026-078).
#
#   take-package.sh FROM        (from the repository root)
#
# The publish job later holds AWS credentials, and the job that built the package holds none, so the package must not
# be able to change what the publish job runs. Only files directly in infrastructure/, issued reports and the package's
# own hand-offs are taken, and never one this repository already has. Anything else stops the run.
set -euo pipefail

[ "$#" -eq 1 ] && [ -d "$1" ] || { echo "usage: take-package.sh FROM" >&2; exit 2; }
from=${1%/}
files=()
while IFS= read -r -d '' path; do
  f=${path#"$from"/}
  case "$f" in
    infrastructure/ocr/*/* | infrastructure/ocr-resigned/*/* | build/package/*) ok=1 ;;
    infrastructure/*/*) ok=0 ;;
    infrastructure/*) ok=1 ;;
    *) ok=0 ;;
  esac
  if [ "$ok" = 0 ] || [ -L "$path" ] || [ ! -f "$path" ] || [ -e "$f" ] || [ -L "$f" ]; then
    echo "::error::take-package: unexpected file in the package: $(printf '%q' "$f") (fail-closed)" >&2
    exit 1
  fi
  files+=("$f")
done < <(find "$from" ! -type d -print0)
[ "${#files[@]}" -gt 0 ] || { echo "::error::take-package: the package is empty (fail-closed)" >&2; exit 1; }
for f in "${files[@]}"; do
  mkdir -p "$(dirname "$f")"
  cp "$from/$f" "$f"
done
echo "took ${#files[@]} package files"
