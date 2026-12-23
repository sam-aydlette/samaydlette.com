#!/usr/bin/env python3
# =============================================================================
# SECURE CONFIGURATION COMPARISON  (CR26 SCG-ENH-CMP)
# =============================================================================
# Compares every setting in the Secure Configuration Guide with its live value:
# the runtime emitter's signed export (/.well-known/security-settings.json) for
# settings read in AWS, and the GitHub API (scripts/system/check-manual-settings.py)
# for the repository settings. Each setting is reported as match, drift,
# not-read (a value the guide expects was not read) or not-observed (the guide
# says why nothing can read it).
#
# The export counts only when its signature verifies against the pinned runtime
# key and it is inside its freshness window (scripts/package/build-vdr-report.py's
# check). With --gate it exits 1 on drift, on a value not read, or on an export
# that does not verify or is stale; the evidence nightly runs it so
# (scripts/system/run-gates.sh scg).
#
#   compare-scg.py --guide secure-configuration-guide.json --settings security-settings.json [--gate]
# =============================================================================

import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "lib"))
from _freshness import load_freshness_config  # noqa: E402

CHECK = "scg.compare"


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
FRESHNESS_REGISTER = REPO_ROOT / "infrastructure" / "schemas" / "freshness-system.json"


def _module(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def holds(a, facts):
    v = facts.get(a["fact"])
    op = a["op"]
    if op == "eq":
        return v == a["value"]
    if op in ("gte", "lte"):
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            return False
        return v >= a["value"] if op == "gte" else v <= a["value"]
    if op == "empty":
        return v == []
    if op == "eq_fact":
        return v is not None and v == facts.get(a["value"])
    return False


def _needed(e):
    return {a["fact"] for a in e["assert"]} | {a["value"] for a in e["assert"] if a["op"] == "eq_fact"}


def compare_facts(e, facts, label):
    # The condition first: a component it excludes (an asymmetric KMS key has no
    # rotation setting) need not carry the facts the assertions read.
    when = e.get("when")
    if when:
        if when["fact"] not in facts:
            return "not-read", f"{label}: {when['fact']} not read"
        if not holds(when, facts):
            return "match", f"{label}: not applicable ({when['fact']} is {json.dumps(facts.get(when['fact']))})"
    missing = sorted(n for n in _needed(e) if n not in facts)
    if missing:
        return "not-read", f"{label}: {', '.join(missing)} not read"
    bad = [a for a in e["assert"] if not holds(a, facts)]
    if bad:
        return "drift", "; ".join(f"{label}: {a['fact']} is {json.dumps(facts.get(a['fact']))}, expected "
                                  f"{a['op']} {json.dumps(a.get('value'))}" for a in bad)
    return "match", f"{label}: as expected"


RANK = {"match": 0, "not-observed": 0, "not-read": 1, "drift": 2}


def compare(guide, export, github):
    """[(setting id, result, detail)] for every setting in the guide. `export` is
    the verified export, or None; `github` is check-manual-settings' result."""
    by_id = {s["id"]: s for s in (export or {}).get("settings", [])}
    out = []
    for s in guide["settings"]:
        e = s["expected"]
        if e["source"] == "not-observed":
            out.append((s["id"], "not-observed", e["reason"]))
            continue
        if e["source"] == "github":
            if github.get("status") == "not_observed":
                out.append((s["id"], "not-read", github.get("detail", "GitHub's API could not be read")))
            else:
                out.append((s["id"], *compare_facts(e, github.get("facts") or {}, "GitHub")))
            continue
        exported = by_id.get(s["id"])
        if export is None or exported is None:
            out.append((s["id"], "not-read", "not in a verified, fresh export"))
            continue
        if not exported.get("components"):
            out.append((s["id"], "not-read", f"no {e['select']['type']} component was exported"))
            continue
        results = [compare_facts(e, c.get("facts") or {}, c["component_id"]) for c in exported["components"]]
        worst = max((r for r, _ in results), key=RANK.get)
        out.append((s["id"], worst, " | ".join(d for r, d in results if r == worst)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--guide", required=True)
    ap.add_argument("--settings", required=True)
    ap.add_argument("--pubkey", default=None, help="pinned runtime key record (default infrastructure/keys/runtime-signing-key.json)")
    ap.add_argument("--gate", action="store_true", help="exit 1 unless every observable setting matches")
    ap.add_argument("--github-recorded", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--now", default=None, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    now = datetime.fromisoformat(a.now.replace("Z", "+00:00")) if a.now else datetime.now(timezone.utc)
    guide = json.loads(Path(a.guide).read_text())
    max_age = next(x["max_age_hours"] for x in load_freshness_config(FRESHNESS_REGISTER, layers=("system",))["artifacts"]
                   if x["path"] == ".well-known/security-settings.json")
    check = _module("build_vdr_report", "build-vdr-report.py").load_runtime_signal(
        a.settings, a.pubkey, now=now, max_age_hours=max_age)
    export = json.loads(Path(a.settings).read_text()) if check["verified"] and check["fresh"] else None
    github = _module("check_manual_settings", "../system/check-manual-settings.py").check_github(a.github_recorded)

    rows = compare(guide, export, github)
    if export is None:
        print(f"{CHECK}: export not used: {check['reason']}")
    elif export.get("guide_version") != guide.get("version"):
        print(f"{CHECK}: note: the export was read against guide version {export.get('guide_version')}, "
              f"this guide is {guide.get('version')}")
    for sid, result, detail in rows:
        print(f"{CHECK}: {result}: {sid}: {detail}")
    counts = {r: sum(1 for _, x, _ in rows if x == r) for r in ("match", "drift", "not-read", "not-observed")}
    print(f"{CHECK}: " + ", ".join(f"{n} {r}" for r, n in counts.items()))
    failed = export is None or counts["drift"] or counts["not-read"]
    return 1 if a.gate and failed else 0


if __name__ == "__main__":
    sys.exit(main())
