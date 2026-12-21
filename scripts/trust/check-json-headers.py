#!/usr/bin/env python3
"""FedRAMP JSON Schemas (FRC-CSO-JSN): public JSON is served for web apps.

The rule asks that public JSON data work with modern web frameworks: CORS lets
a web application on another origin read it, Content-Type is application/json,
and X-Content-Type-Options is nosniff. This check asks the live site, from
outside, the way a browser on another origin would: a GET with an Origin
header for each published .json file, then reads the three response headers.

Usage: check-json-headers.py --base https://samaydlette.com/.well-known FILE...
Exit 0: every file serves all three. Exit 1: any file does not, or could not be
fetched; each failure names the file and the header.
"""

import argparse
import sys
import urllib.error
import urllib.request

ORIGIN = "https://example.org"


def problems(headers):
    """What is wrong with one response's headers ({lower-case name: value})."""
    out = []
    ctype = headers.get("content-type", "")
    if ctype.split(";", 1)[0].strip().lower() != "application/json":
        out.append(f"Content-Type is {ctype or 'missing'}, not application/json")
    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        out.append("X-Content-Type-Options is not nosniff")
    if headers.get("access-control-allow-origin", "").strip() not in ("*", ORIGIN):
        out.append("Access-Control-Allow-Origin does not admit another origin")
    return out


def fetch_headers(url, timeout=30):
    req = urllib.request.Request(url, headers={"Origin": ORIGIN}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https URL from --base)
        return {k.lower(): v for k, v in resp.headers.items()}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", required=True, help="URL the files are served under, e.g. https://example.com/.well-known")
    ap.add_argument("files", nargs="+", help="published .json file names")
    args = ap.parse_args(argv)
    if not args.base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        ap.error("--base must be an https URL (or a local test server)")

    failed = 0
    for name in args.files:
        url = f"{args.base.rstrip('/')}/{name}"
        try:
            found = problems(fetch_headers(url))
        except (urllib.error.URLError, OSError) as e:
            found = [f"could not be fetched ({type(e).__name__})"]
        for p in found:
            print(f"  {name}: {p}", file=sys.stderr)
        failed += bool(found)
    if failed:
        print(f"JSON headers: {failed} of {len(args.files)} file(s) not served for web apps (FRC-CSO-JSN)", file=sys.stderr)
        return 1
    print(f"JSON headers OK: {len(args.files)} file(s) serve CORS, application/json and nosniff")
    return 0


if __name__ == "__main__":
    sys.exit(main())
