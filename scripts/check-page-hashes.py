#!/usr/bin/env python3
"""Every published page still matches the inventory (VDR-TFR-MVX).

Fetches each html_artifact the canonical inventory lists from the live site,
as a visitor would, and compares its SHA-256 with the hash the inventory
recorded at deploy. A changed page, a missing page or a failed fetch fails the
check: a page nobody deployed is either tampering or drift, and either way the
inventory no longer describes what is served.

Usage:
    check-page-hashes.py --inventory ksi-signal.json [--origin https://samaydlette.com]

--origin may be a file:// URL to a directory (the test fixtures). The inventory
must already be verified (the nightly checks its Sigstore bundle first).
Exit 0 when every page matches, 1 otherwise.
"""
import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CHECK = "pages.hash"
DEFAULT_ORIGIN = "https://samaydlette.com"


def pages(inventory):
    """[(path, sha256)] for every html_artifact. A malformed entry fails closed."""
    out = []
    for c in inventory.get("components") or []:
        if c.get("type") != "html_artifact":
            continue
        path = (c.get("attributes") or {}).get("path")
        digest = (c.get("global_id") or {}).get("sha256")
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in path.split("/"):
            raise ValueError(f"{c.get('component_id')}: page path {path!r} is not a relative site path")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError(f"{c.get('component_id')}: no SHA-256 recorded")
        out.append((path, digest))
    if not out:
        raise ValueError("the inventory lists no pages")
    return out


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={
        "User-Agent": "samaydlette-page-hashes/1",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https origin or file:// fixture, fixed by the caller
        return resp.read()


def check(inventory, origin):
    """[failure message] for every page that does not match; empty when all do."""
    base = origin.rstrip("/") + "/"
    failures = []
    for path, want in pages(inventory):
        url = base + urllib.parse.quote(path)
        try:
            got = hashlib.sha256(fetch(url)).hexdigest()
        except (urllib.error.URLError, OSError) as exc:
            failures.append(f"{path}: could not fetch ({exc})")
            continue
        if got != want:
            failures.append(f"{path}: served sha256 {got} != inventory {want}")
    return failures


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--origin", default=DEFAULT_ORIGIN)
    args = ap.parse_args(argv)
    try:
        inventory = json.loads(Path(args.inventory).read_text())
        failures = check(inventory, args.origin)
        total = len(pages(inventory))
    except (OSError, ValueError) as exc:
        print(f"::error::✗ {CHECK}: {exc}", file=sys.stderr)
        return 1
    for f in failures:
        print(f"::error::✗ {CHECK}: {f}".replace("\n", " "), file=sys.stderr)
    if failures:
        print(f"✗ {CHECK}: {len(failures)} of {total} page(s) do not match the inventory", file=sys.stderr)
        return 1
    print(f"✓ {CHECK}: all {total} page(s) match the inventory")
    return 0


if __name__ == "__main__":
    sys.exit(main())
