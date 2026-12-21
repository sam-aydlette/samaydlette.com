#!/usr/bin/env python3
"""The trust center's status history: one point per day, append-only.

The trust center's trends (rules and KSIs Implemented, the escalation rate,
reconciliation invariants held, policy checks run per deploy, components in
the inventory) need a history. Each deploy publishes a fresh trust-center.json
and ksi-signal.json; this ledger keeps one point per day from them, published
at /.well-known/trust-center-history.json and signed by the deploy.

THREE MODES

  build:        --trust-center FILE --ksi-signal FILE --history LEDGER [--points FILE]
      Run by the deploy after build-trust-center.py. Merges the reviewed
      reconstruction (--points) first, then this build's point, into the
      ledger fetched from the live site. Reads no AWS API.

  reconstruct:  --bucket BUCKET --out FILE
      Rebuilds points from the stored object versions of both artifacts (the
      bucket is versioned; noncurrent versions expire after 90 days). Needs
      s3:ListBucketVersions and s3:GetObjectVersion, which the operator has
      and the deploy role does not. Run once, by hand; the output is committed
      to data/ and reviewed in a pull request.

The split follows scripts/package/backfill-vdr-trend.py: the reconstruction is
reviewable input, and the deploy still generates and signs the artifact. Every
point, live or reconstructed, comes from point_from(), so the two cannot
differ in shape. Existing ledger points always win over reconstructed ones, so
the merge can fill gaps but never rewrite recorded history, and re-running it
changes nothing. Today's live point replaces an earlier point from the same
day: the last deploy of a day is that day's point.

Stdlib only; fails closed on unreadable input.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

KEEP_DAYS = 400
RECONCILED = re.compile(r"(\d+) of (\d+) invariants held")
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}$")


def _counts(value):
    """A {status: count} map with integer counts, or None."""
    if not isinstance(value, dict):
        return None
    out = {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)}
    return out or None


def point_from(trust_center, ksi_signal):
    """One day's point. The date is the trust center's generated_at; the KSI
    signal must be the inventory that trust center was built from."""
    date = str(trust_center.get("generated_at") or "")[:10]
    if not ISO_DATE.match(date):
        raise SystemExit("trust-center-history: the trust center has no generated_at date (fail-closed)")
    if trust_center.get("ksi_signal_id") != ksi_signal.get("signal_id"):
        raise SystemExit("trust-center-history: the trust center and the KSI signal name different inventories (fail-closed)")
    posture = trust_center.get("posture") or {}
    point = {
        "date": date,
        "signal_id": ksi_signal.get("signal_id"),
        "rules": _counts((posture.get("rules") or {}).get("by_status")),
        "ksis": _counts((posture.get("ksis") or {}).get("by_status")),
        "escalation_rate": (trust_center.get("escalation_rate") or {}).get("rate"),
        "decisions_pending": len(trust_center.get("decisions_pending") or []),
        "decisions_recorded": len(trust_center.get("decision_log") or []),
        "validations": len(ksi_signal.get("validations") or []),
        "components": len(ksi_signal.get("components") or []),
        "invariants_held": None,
        "invariants": None,
    }
    for item in trust_center.get("picture") or []:
        if isinstance(item, dict) and item.get("id") == "reconciliation":
            m = RECONCILED.match(str(item.get("detail") or ""))
            if m:
                point["invariants_held"], point["invariants"] = int(m.group(1)), int(m.group(2))
    if not isinstance(point["escalation_rate"], (int, float)) or isinstance(point["escalation_rate"], bool):
        point["escalation_rate"] = None
    return point


INTS = ("decisions_pending", "decisions_recorded", "validations", "components", "invariants_held", "invariants")


def _clean(p):
    """A carried-forward point, reduced to the point shape. The previous ledger
    is read back from the live site and the reconstruction from a file, so
    neither is trusted: unknown fields are dropped and mistyped values become
    None, and a point without a valid date is dropped."""
    if not isinstance(p, dict) or not ISO_DATE.match(str(p.get("date", ""))):
        return None
    num = lambda v, kinds: v if isinstance(v, kinds) and not isinstance(v, bool) else None  # noqa: E731
    out = {"date": p["date"], "signal_id": p["signal_id"] if isinstance(p.get("signal_id"), str) else None,
           "rules": _counts(p.get("rules")), "ksis": _counts(p.get("ksis")),
           "escalation_rate": num(p.get("escalation_rate"), (int, float))}
    out.update({k: num(p.get(k), int) for k in INTS})
    return {k: out[k] for k in ("date", "signal_id", "rules", "ksis", "escalation_rate", *INTS)}


def merge(existing, reconstructed, live=None, keep_days=KEEP_DAYS):
    """Existing points win over reconstructed ones; the live point wins over both."""
    by_date = {c["date"]: c for c in map(_clean, reconstructed) if c}
    by_date.update({c["date"]: c for c in map(_clean, existing) if c})
    if live:
        by_date[live["date"]] = live
    return sorted(by_date.values(), key=lambda p: p["date"])[-keep_days:]


def _load(path, required=True):
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        if required:
            raise SystemExit(f"trust-center-history: missing input {path}")
        return None
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError:
        raise SystemExit(f"trust-center-history: {path} is not JSON") from None


def build(a):
    tc, sig = _load(a.trust_center), _load(a.ksi_signal)
    ledger = _load(a.history, required=False) or {}
    previous = ledger.get("points") if isinstance(ledger.get("points"), list) else []
    reconstructed = (_load(a.points, required=False) or {}).get("points") or [] if a.points else []
    live = point_from(tc, sig)
    points = merge(previous, reconstructed, live)
    out = {
        "about": "One point per day from the trust center and the KSI signal it was built from. Append-only: earlier points are never rewritten.",
        "system_id": sig.get("system_id"),
        "updated_at": tc.get("generated_at"),
        "commit": tc.get("commit"),
        "keep_days": KEEP_DAYS,
        "points": points,
    }
    Path(a.history).write_text(json.dumps(out, indent=2) + "\n")
    print(f"trust-center-history: {len(points)} point(s); latest {live['date']}")


def _aws(*args):
    return subprocess.run(["aws", *args], capture_output=True, text=True, check=True).stdout


def _versions(bucket, key):
    """[(last_modified, version_id)] for one object key."""
    out = json.loads(_aws("s3api", "list-object-versions", "--bucket", bucket, "--prefix", key, "--output", "json") or "{}")
    return sorted((v["LastModified"], v["VersionId"]) for v in out.get("Versions", []) if v.get("Key") == key)


def reconstruct(a):
    points = {}
    with tempfile.TemporaryDirectory() as tmp:
        def fetch(key, vid):
            dest = Path(tmp) / "obj.json"
            _aws("s3api", "get-object", "--bucket", a.bucket, "--key", key, "--version-id", vid, str(dest))
            try:
                return json.loads(dest.read_text())
            except json.JSONDecodeError:
                return None
        signals = {}
        for _, vid in _versions(a.bucket, ".well-known/ksi-signal.json"):
            s = fetch(".well-known/ksi-signal.json", vid)
            if isinstance(s, dict) and s.get("signal_id"):
                signals[s["signal_id"]] = s
        for _, vid in _versions(a.bucket, ".well-known/trust-center.json"):
            tc = fetch(".well-known/trust-center.json", vid)
            sig = signals.get((tc or {}).get("ksi_signal_id")) if isinstance(tc, dict) else None
            if not sig:
                continue
            try:
                p = point_from(tc, sig)
            except SystemExit:
                continue
            points[p["date"]] = p  # versions are oldest first: the day's last build wins
    out = {"about": "Reconstructed from stored object versions of trust-center.json and ksi-signal.json by "
                    "scripts/trust/build-trust-center-history.py reconstruct. Merged into the ledger on every deploy; "
                    "points the ledger already holds always win.",
           "points": sorted(points.values(), key=lambda p: p["date"])}
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    print(f"trust-center-history: reconstructed {len(out['points'])} point(s)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("build")
    b.add_argument("--trust-center", default="trust-center.json")
    b.add_argument("--ksi-signal", default="ksi-signal.json")
    b.add_argument("--history", default="trust-center-history.json")
    b.add_argument("--points", help="the committed reconstruction (data/trust-center-history-backfill.json)")
    r = sub.add_parser("reconstruct")
    r.add_argument("--bucket", required=True)
    r.add_argument("--out", required=True)
    a = ap.parse_args()
    (build if a.mode == "build" else reconstruct)(a)


if __name__ == "__main__":
    sys.exit(main())
