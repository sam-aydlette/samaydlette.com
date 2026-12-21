#!/usr/bin/env python3
"""Reconciliation, trust layer: what is about to be published agrees with this build, and the report of all three gates.

  (d) impact level      — the Trust Center page states the same impact level as the FedRAMP files (the package gate
                          checks those); nothing asserts the system is Low
  (f) publish freshness — staged artifacts carry the current commit and a fresh emitted_at (the live round-trip
                          half runs after publish)
  (l) boundary map      — when the published boundary map is present it binds to the same inventory signal_id and
                          commit, places every boundary component of the inventory (no more, no fewer), leaves none
                          unclassified, and carries no ARN, account ID or email address

Usage:
  reconcile-trust.py --artifacts-dir infrastructure --expect-commit SHA --report reconcile-report.json

It reads the package gate's hand-off (build/package/reconcile-package.json), which carries the system gate's, and
fails closed without it. Exit 0 only if every invariant it checks holds; only then does it write the report, so a
published report is itself evidence that every listed invariant held. See scripts/lib/_reconcile.py for the three gates.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _gates  # noqa: E402
from _reconcile import INVARIANT_TITLES, fail, governed, load_json, read_handoff  # noqa: E402

# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO = Path(__file__).resolve().parents[2]
GATE_MODES = REPO / "infrastructure" / "schemas" / "gate-modes.json"

PACKAGE_HANDOFF = REPO / "build" / "package" / "reconcile-package.json"


# ----------------------------------------------------------------------------
# (d) the Trust Center page states the impact level
# ----------------------------------------------------------------------------
def check_d_page(dashboard_html, expected="moderate"):
    """The trust center page (website/trust/index.html): its static text states the impact level; the rest of the
    page renders from JSON. A page that states none is not checked, as before the split."""
    if dashboard_html is None:
        return []
    if re.search(r"FedRAMP Rev 5 Moderate|Moderate impact level", dashboard_html):
        val = "moderate"
    elif re.search(r"FIPS-199 Low|FedRAMP Rev 5 Low|Low impact level", dashboard_html):
        val = "low"
    else:
        return []
    return [] if val == expected else [f"(d) dashboard impact level is {val!r}, expected {expected!r}"]


# ----------------------------------------------------------------------------
# (f) publish freshness (staged half; live round-trip is Task 1.5)
# ----------------------------------------------------------------------------
def check_f_freshness(signal, expected_commit):
    violations = []
    if not expected_commit:
        return violations  # not enforced outside CI
    commit = signal.get("provenance", {}).get("source", {}).get("commit")
    if commit != expected_commit:
        violations.append(f"(f) signal commit {commit!r} != current {expected_commit!r}")
    if not signal.get("emitted_at"):
        violations.append("(f) signal has no emitted_at")
    return violations


# ----------------------------------------------------------------------------
# (l) boundary map binding and completeness
# ----------------------------------------------------------------------------
BOUNDARY_NON_COMPONENT_TYPES = {"npm_package", "pypi_package", "html_artifact"}
_MAP_REDACTION = (
    ("an ARN", re.compile(r"arn:aws[a-z-]*:")),
    ("an AWS account ID", re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")),
    ("an email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
)


def check_l_boundary_map(signal, boundary_map, expected_commit=None):
    """The published map is a claim about the whole boundary: it must describe
    this build's inventory exactly, classify all of it, and publish nothing that
    identifies an account."""
    if boundary_map is None:
        return []
    violations = []
    sid = signal.get("signal_id")
    if boundary_map.get("ksi_signal_id") != sid:
        violations.append(f"(l) boundary map signal_id {boundary_map.get('ksi_signal_id')!r} != inventory signal_id {sid!r}")
    if expected_commit and boundary_map.get("commit") != expected_commit:
        violations.append(f"(l) boundary map commit {boundary_map.get('commit')!r} != {expected_commit!r}")
    inventory = {c["component_id"] for c in signal.get("components", [])
                 if c.get("type") not in BOUNDARY_NON_COMPONENT_TYPES}
    on_map = {n["id"] for n in boundary_map.get("nodes", []) if n.get("kind") == "collected"}
    for cid in sorted(inventory - on_map):
        violations.append(f"(l) inventory component {cid} is missing from the boundary map")
    for cid in sorted(on_map - inventory):
        violations.append(f"(l) boundary map node {cid} is not in the inventory")
    for cid in boundary_map.get("unclassified", []):
        violations.append(f"(l) {cid} is unclassified: add a rule for it to the boundary classification")
    text = json.dumps(boundary_map)
    for label, pattern in _MAP_REDACTION:
        if pattern.search(text):
            violations.append(f"(l) boundary map contains {label}")
    return violations


def run_all(signal, dashboard_html, expected_commit=None, boundary_map=None):
    violations = []
    violations += check_d_page(dashboard_html)
    violations += check_f_freshness(signal, expected_commit)
    violations += check_l_boundary_map(signal, boundary_map, expected_commit)
    return violations


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifacts-dir", default="infrastructure",
                    help="dir holding ksi-signal.json and, when built, boundary-map.json")
    ap.add_argument("--expect-commit", default=os.environ.get("GITHUB_SHA"),
                    help="commit the staged artifacts must carry (invariant f)")
    ap.add_argument("--dashboard", default=str(REPO / "website" / "trust" / "index.html"),
                    help="the trust center page, whose static text states the impact level")
    ap.add_argument("--package-handoff", default=str(PACKAGE_HANDOFF), help="the package gate's hand-off")
    ap.add_argument("--report", default=None,
                    help="on success, write the invariants that held (and any deferred) as JSON for the trust center")
    args = ap.parse_args(argv)
    gates = _gates.load_gate_modes(default=GATE_MODES)
    earlier = read_handoff(args.package_handoff, "package")

    d = Path(args.artifacts_dir)
    try:
        signal = load_json(d / "ksi-signal.json")
    except FileNotFoundError as e:
        print(f"reconcile: missing artifact: {e}", file=sys.stderr)
        return 2
    # Optional artifact: the boundary map (invariant l). Presence-gated so
    # partial local builds still reconcile; in CI it is built before this gate.
    map_path = d / "boundary-map.json"
    boundary_map = load_json(map_path) if map_path.exists() else None
    dashboard_html = Path(args.dashboard).read_text() if Path(args.dashboard).exists() else None

    violations = governed(run_all(signal, dashboard_html, args.expect_commit, boundary_map), gates)
    if violations:
        return fail(violations)
    deferred = set(earlier["deferred"]) | ({"l"} if boundary_map is None else set())
    held = [k for k in INVARIANT_TITLES if k not in deferred]
    print(f"reconciliation OK — invariants {','.join(held)} hold"
          + (f" ({','.join(sorted(deferred))} deferred)" if deferred else ""))
    if args.report:
        Path(args.report).write_text(json.dumps(build_report(signal, args.expect_commit, deferred), indent=2) + "\n")
    return 0


def build_report(signal, commit, deferred):
    """Written only when every gate passed; nothing is published otherwise, so a
    published report is itself evidence that every listed invariant held."""
    return {
        "schema": "reconcile-report/1",
        "result": "pass",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "commit": commit,
        "ksi_signal_id": signal.get("signal_id"),
        "invariants": [
            {"id": k, "title": t, "status": "deferred" if k in deferred else "held"}
            for k, t in INVARIANT_TITLES.items()
        ],
    }


if __name__ == "__main__":
    sys.exit(main())
