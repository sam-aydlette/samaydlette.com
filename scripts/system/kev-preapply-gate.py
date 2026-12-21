#!/usr/bin/env python3
"""G1 before apply: do not deploy anything with a Known Exploited Vulnerability (VDR-CSO-AKE).

The VDR's KEV block (vdr.kev) runs after `terraform apply`, so a package with a
KEV would already be live when it fired. This gate runs in the deploy's
pre-apply stage, over the same inputs the detection gate checks there: the CISA
KEV catalog and the Grype scan of every tree the app manifest lists (the commit
about to be deployed). Any match whose CVE, or a CVE Grype relates it to, is in
the catalog stops the deploy before anything is applied. A decision record does
not clear it, as with vdr.kev: the fix is to upgrade the package. An input that
is missing or unreadable also stops the deploy, since no match found in it is
not evidence of none.

Exit 0: no match. Exit 1: a match, or an input could not be read.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _gates  # noqa: E402

CHECK = "preapply.kev"


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_MODES = REPO_ROOT / "infrastructure" / "schemas" / "gate-modes.json"


class InputError(Exception):
    pass


def _load(path, what):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise InputError(f"{what} {path} could not be read: {type(e).__name__}") from None


def kev_ids(path):
    doc = _load(path, "KEV catalog")
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    ids = {str(v.get("cveID")).upper() for v in vulns or [] if isinstance(v, dict) and v.get("cveID")}
    if not ids:
        raise InputError(f"KEV catalog {path} lists no vulnerabilities")
    return ids


def _cves(match):
    vuln = match.get("vulnerability") or {}
    ids = [vuln.get("id")] + [r.get("id") for r in match.get("relatedVulnerabilities") or [] if isinstance(r, dict)]
    return {str(i).upper() for i in ids if i and str(i).upper().startswith("CVE-")}


def kev_matches(grype_paths, kev):
    """[(tree file, package@version, CVE)] for every scan match in the catalog."""
    hits = []
    for path in grype_paths:
        doc = _load(path, "Grype scan")
        matches = doc.get("matches") if isinstance(doc, dict) else None
        if not isinstance(matches, list):
            raise InputError(f"Grype scan {path} has no matches[]")
        for m in matches:
            art = m.get("artifact") or {}
            pkg = f"{art.get('name', '?')}@{art.get('version', '?')}"
            hits += [(Path(path).name, pkg, cve) for cve in sorted(_cves(m) & kev)]
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kev", required=True, help="CISA KEV catalog JSON")
    ap.add_argument("--grype", required=True, nargs="+", help="Grype JSON scans of the trees to deploy")
    args = ap.parse_args(argv)

    gates = _gates.load_gate_modes(default=GATE_MODES)
    try:
        hits = kev_matches(args.grype, kev_ids(args.kev))
    except InputError as e:
        problem = str(e)
    else:
        if not hits:
            print(f"pre-apply KEV gate: OK — {len(args.grype)} scan(s), no Known Exploited Vulnerability")
            return 0
        problem = "; ".join(f"{cve} in {pkg} ({tree})" for tree, pkg, cve in hits)

    if not _gates.blocks(gates, CHECK):
        _gates.record_event(gates, CHECK, problem)
        return 0
    print(f"::error::G1 {CHECK}: {_gates._clean(problem)}", file=sys.stderr)
    print("Nothing was applied. Upgrade the package past the Known Exploited Vulnerability "
          "(VDR-CSO-AKE); a decision record does not clear it.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
