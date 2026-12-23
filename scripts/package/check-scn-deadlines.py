#!/usr/bin/env python3
"""Fail when notice of a finished adaptive change is overdue (SCN-ADP-NTF).

Compares the SCN register in this checkout with the published notifications. A
change the register shows as finished must be published as finished within the
rule's business days. Runs daily (.github/workflows/scn-deadlines.yml), because
the lapse is a deploy that did not happen, which no deploy can catch.

A notice that was given late is not an open item: the published file says so for
good, and this prints the count. A finished change the register does not show as
finished cannot be seen here.

    check-scn-deadlines.py --published published-scn.json    # signature already verified

Exit 0 nothing overdue, 1 an overdue notice or an input that cannot be read.
"""

import argparse
import importlib.util
import sys
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _rules  # noqa: E402
from _ocr_calendar import add_business_days  # noqa: E402


def _build_scn():
    spec = importlib.util.spec_from_file_location("build_scn", Path(__file__).resolve().parent / "build-scn.py")
    if spec is None or spec.loader is None:
        raise SystemExit("::error::SCN deadlines: build-scn.py cannot be loaded")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


scn = _build_scn()


def check(rows, published, today, scn_dir=scn.SCN_DIR):
    """(overdue, waiting): finished adaptive changes with no published notice, past their due date and before it."""
    overdue, waiting = [], []
    fid = scn.fedramp_id(scn.SYSTEM_PROFILE)
    for row in rows:
        n = scn.notification(row, fid, scn_dir)
        if not n or n["changeType"] != "Adaptive" or not n["planAndTimeline"].get("plannedCompletion"):
            continue
        sid, finish = row["scn_id"].strip(), date.fromisoformat(n["planAndTimeline"]["plannedCompletion"])
        shown = published["notes"].get(sid, {}).get("planAndTimeline", {}).get("plannedCompletion")
        if shown == finish.isoformat() or scn.given_in(published, sid, finish):
            continue
        due = add_business_days(finish, _rules.adaptive_notice_business_days())
        (overdue if today > due else waiting).append(
            f"{sid} finished {finish}; its notice was due {due} and is not published")
    return overdue, waiting


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scn-register", default=str(scn.SCN_DIR / "scn-register.csv"))
    ap.add_argument("--published", required=True)
    ap.add_argument("--today", type=date.fromisoformat, default=datetime.now(timezone.utc).date())
    a = ap.parse_args(argv)
    rows = scn.read_register(a.scn_register)
    if not rows:
        raise SystemExit(f"::error::SCN deadlines: {a.scn_register} has no changes (fail-closed)")
    published = scn.load_published(a.published)
    overdue, waiting = check(rows, published, a.today)
    for item in overdue:
        print(f"::error::SCN notice overdue: {item}. Start a deploy to publish it (SCN-ADP-NTF).")
    for item in waiting:
        print(f"Not yet due: {item.replace(' was due ', ' is due ')} yet.")
    late = sum((n["providerExtensions"].get("notice") or {}).get("result") == scn.LATE
               for n in published["notes"].values())
    print(f"SCN deadlines on {a.today}: {len(overdue)} overdue, {len(waiting)} waiting; "
          f"the published file records {late} late notices.")
    return 1 if overdue else 0


if __name__ == "__main__":
    sys.exit(main())
