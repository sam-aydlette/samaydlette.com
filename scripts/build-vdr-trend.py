#!/usr/bin/env python3
# =============================================================================
# VDR VULN TREND LEDGER  (RA-5(6) Automated Trend Analyses)
# =============================================================================
# Appends each VDR run's vulnerability summary to a rolling history, published at
# /.well-known/vdr-trend.json so the live trust dashboard can render the cross-run
# trend. This is the automated trend analysis RA-5(6) asks for, made public.
#
# One point per day (upsert by the VDR report's emitted_at date), rolling window
# of ~6 months. The point tracks the CVE-keyed ledger (unique/open CVEs), the
# blocking + KEV counts, the PAIN histogram, and risk-accepted config findings.
#
# Run after build-vdr-report.py, with the published ledger fetched first:
#   build-vdr-trend.py --report vdr-report.json --trend vdr-trend.json
# The ledger is package output: by default it is written under build/package/,
# and the publish step copies it into the published tree.
# =============================================================================

import argparse
import json
from pathlib import Path


# The published point shape. Exported so backfill-vdr-trend.py reconstructs
# historical points through exactly this function — a second implementation
# would drift from the live one silently, and the ledger is meant to be one
# comparable series, not two shapes concatenated at a seam.
# A trend point keeps its own field names, so the series reads the same across
# the report's rename: risk_accepted was one count before it split into
# risk_accepted_findings and suppressed_checks. The open-finding counts are named
# for what they count (schema 2.0.0); points written before then are renamed on
# load by _migrate, so the published series keeps one shape.
OLD_NAMES = {"total_findings": "open_findings", "by_pain": "open_by_pain"}


def _migrate(p):
    """A pre-2.0.0 point with the open-finding counts under their old names, renamed."""
    return {OLD_NAMES.get(k, k): v for k, v in p.items()}


def _open_findings(s):
    return s.get("open_findings", s.get("total_findings", 0))


def _accepted(s):
    if "risk_accepted_findings" in s or "suppressed_checks" in s:
        return s.get("risk_accepted_findings", 0) + s.get("suppressed_checks", 0)
    return s.get("risk_accepted", 0)


def point_from_report(rpt):
    s = rpt.get("summary", {})
    date = (rpt.get("emitted_at") or "")[:10]
    if not date:
        raise SystemExit("VDR report has no emitted_at date")
    return {
        "date": date,
        "unique_cves": s.get("unique_cves", 0),
        "open_cves": s.get("unique_cves_open", 0),
        "blocking": s.get("blocking", 0),
        "kev": s.get("kev", 0),
        "open_by_pain": s.get("by_pain", {}),
        "open_findings": _open_findings(s),
        "risk_accepted": _accepted(s),
    }


# Upsert by date, chronological, trimmed to the rolling window. Shared with the
# backfill so both paths order and trim identically.
def merge_points(existing, incoming, keep_days):
    by_date = {p["date"]: _migrate(p) for p in existing if p.get("date")}
    for p in incoming:
        by_date[p["date"]] = _migrate(p)
    points = sorted(by_date.values(), key=lambda p: p["date"])
    return points[-keep_days:]


TREND = Path(__file__).resolve().parent.parent / "build" / "package" / "vdr-trend.json"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default="vdr-report.json", help="the VDR report (build-vdr-report.py's output)")
    ap.add_argument("--trend", default=str(TREND), help="the ledger to extend, fetched from the published one")
    ap.add_argument("--keep-days", type=int, default=190)
    a = ap.parse_args()

    rpt = json.loads(Path(a.report).read_text())
    point = point_from_report(rpt)
    date = point["date"]

    tp = Path(a.trend)
    trend = json.loads(tp.read_text()) if tp.exists() else {"points": []}
    points = merge_points(trend.get("points", []), [point], a.keep_days)

    # The series stays one shape (see _migrate and _accepted); bump this when the
    # point shape changes.
    trend["schema_version"] = "2.0.0"
    trend["system_id"] = rpt.get("system_id")
    trend["control"] = "RA-5(6) — automated vulnerability trend analysis"
    trend["updated_at"] = rpt.get("emitted_at")
    # REQ-GOV-2: the profile and conformance results of the report this point came from.
    trend["profile"] = (rpt.get("methodology") or {}).get("profile")
    trend["points"] = points
    tp.parent.mkdir(parents=True, exist_ok=True)
    tp.write_text(json.dumps(trend, indent=2) + "\n")
    print(f"vdr-trend: {len(points)} point(s); latest {date} "
          f"open_cves={point['open_cves']} blocking={point['blocking']} kev={point['kev']}")


if __name__ == "__main__":
    main()
