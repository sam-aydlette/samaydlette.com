#!/usr/bin/env python3
# =============================================================================
# SIGNIFICANT CHANGE NOTIFICATIONS  (CR26 SCN)
# =============================================================================
# Publishes every Adaptive and Transformative change in the SCN register as a
# notification in FedRAMP's schema (SCN-CSO-INF), in JSON and Markdown
# (SCN-CSO-HRM), with an Atom feed as the notification mechanism the package
# documents (SCN-CSO-NOM). Rows are never dropped, so every notification since
# the first stays available, more than the 12 months SCN-CSO-HIS requires.
# Routine recurring changes get no notification (SCN-RTR-NNR), and changes the
# analysis found not significant are not in the register at all.
#
# Each notification is validated against FedRAMP's schema on its own; the file
# around them carries this build's inventory signal_id. Fail-closed: a row with
# a missing field, a bad date or an unknown change type stops the build.
#
#   build-scn.py --scn-register ../docs/scn/scn-register.csv --ksi-signal ksi-signal.json
# =============================================================================

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _fedramp_schema as fs  # noqa: E402
from _common import commit as _commit, fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCN_DIR = REPO / "docs" / "scn"
RECORD_BASE = "https://github.com/sam-aydlette/samaydlette.com/blob/main/docs/scn/"
BASE = "https://samaydlette.com/.well-known/"
JSON_NAME = "significant-change-notifications.json"
FEED_NAME = "significant-change-notifications.atom"
NOTIFIED = {"adaptive": "Adaptive", "transformative": "Transformative"}
NOT_NOTIFIED = {"routine-recurring"}  # SCN-RTR-NNR: no formal notification
REQUIRED = ("scn_id", "scn_type", "categorization_rationale", "short_description", "reason_for_change",
            "customer_impact", "plan_and_timeline", "new_risks_summary", "approver_name", "approver_title",
            "status", "date_initiated")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MECHANISM = ("Notifications are published here, signed, on every deploy: this file, its Markdown rendering and "
             f"an Atom feed ({BASE}{FEED_NAME}) that a reader can subscribe to. The certification package "
             "overview lists all three. There are no agency customers to address, so nothing is emailed.")
RETENTION = ("Every notification since the first is kept; register rows are never deleted (SCN-CSO-HIS asks for "
             "12 months).")


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"


def _fail(msg):
    raise SystemExit(f"::error::SCN: {msg} (fail-closed)")


def read_register(path):
    """The register's rows. A row with more or fewer fields than the header fails:
    a stray comma shifts every field after it."""
    with Path(path).open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if not rows:
        _fail(f"{path} is empty")
    header, out = rows[0], []
    for n, r in enumerate(rows[1:], start=2):
        if not r:
            continue
        if len(r) != len(header):
            _fail(f"{path} line {n} ({r[0]}): {len(r)} fields, header has {len(header)}")
        out.append(dict(zip(header, r, strict=True)))
    return out


def record_file(scn_id, scn_dir=SCN_DIR):
    """The change's record (its copy of the security impact analysis)."""
    found = sorted(Path(scn_dir).glob(f"{scn_id}-*.md"))
    if len(found) != 1:
        _fail(f"{scn_id}: expected one record in {scn_dir}, found {len(found)}")
    return found[0].name


def notification(row, fid, scn_dir=SCN_DIR):
    """One row as a notification in FedRAMP's schema, or None for a change that gets none."""
    sid = row.get("scn_id", "").strip() or "?"
    kind = row.get("scn_type", "").strip().lower()
    if kind in NOT_NOTIFIED:
        return None
    if kind not in NOTIFIED:
        _fail(f"{sid}: unknown change type {row.get('scn_type')!r}")
    missing = [k for k in REQUIRED if not (row.get(k) or "").strip()]
    if missing:
        _fail(f"{sid}: missing {', '.join(missing)} (SCN-CSO-INF)")
    start, finish = row["date_initiated"].strip(), (row.get("date_finished") or "").strip()
    for name, d in (("date_initiated", start), ("date_finished", finish)):
        if d and not DATE.match(d):
            _fail(f"{sid}: {name} {d!r} is not a date")
    record = RECORD_BASE + record_file(sid, scn_dir)
    plan = {"summary": row["plan_and_timeline"].strip(), "plannedStart": start}
    if finish:
        plan["plannedCompletion"] = finish
    n = {
        "$schema": fs.stamp("scn"),
        "certificationPackageOverviewUri": fs.CPO_URI,
        "changeType": NOTIFIED[kind],
        "changeTypeExplanation": row["categorization_rationale"].strip(),
        "changeDescription": row["short_description"].strip(),
        "reason": row["reason_for_change"].strip(),
        "customerImpact": row["customer_impact"].strip(),
        "planAndTimeline": plan,
        "impactAnalysis": record,  # the record holds the copy of the security impact analysis
        "providerExtensions": {
            "scnId": sid,
            "fedrampId": fid,
            "status": row["status"].strip(),
            "approver": {"name": row["approver_name"].strip(), "title": row["approver_title"].strip()},
            "newRisksSummary": row["new_risks_summary"].strip(),  # SCN-ADP-NTF
            "record": record,  # SCN-CSO-ARI: the full record, with its verification
        },
    }
    for field, col in (("assessorName", "assessor_name"), ("relatedVulnerability", "related_vulnerability")):
        if (row.get(col) or "").strip():
            n[field] = row[col].strip()
    errors = fs.validate(n, "scn")
    if errors:
        _fail(f"{sid} does not validate against {fs.SCHEMAS['scn']}: {errors[:3]}")
    return n


def _sort_key(n):
    p = n["planAndTimeline"]
    return (p.get("plannedCompletion") or p["plannedStart"], n["providerExtensions"]["scnId"])


def build(rows, signal_id, now, commit, scn_dir=SCN_DIR):
    fid = fedramp_id(SYSTEM_PROFILE)
    notes = [n for n in (notification(r, fid, scn_dir) for r in rows) if n]
    notes.sort(key=_sort_key, reverse=True)
    ids = [n["providerExtensions"]["scnId"] for n in notes]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        _fail(f"duplicate SCN ids: {dupes}")
    return {
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),
        "signal_id": signal_id,
        "emitted_at": now.isoformat(),
        "commit": commit,
        "notification_mechanism": MECHANISM,  # SCN-CSO-NOM
        "retention": RETENTION,  # SCN-CSO-HIS
        "notifications": notes,
    }


def render_markdown(doc):
    out = ["# Significant Change Notifications", "",
           f"_{len(doc['notifications'])} notifications. Built {doc['emitted_at']} from commit "
           f"`{doc['commit']}`, inventory `{doc['signal_id']}`._", "",
           doc["notification_mechanism"], "", doc["retention"], ""]
    for n in doc["notifications"]:
        x, p = n["providerExtensions"], n["planAndTimeline"]
        out += [f"## {x['scnId']}: {n['changeDescription']}", "",
                f"- **Type:** {n['changeType']}. {n['changeTypeExplanation']}",
                f"- **Status:** {x['status']}",
                f"- **Started / finished:** {p['plannedStart']} / {p.get('plannedCompletion', 'not yet')}",
                f"- **Reason:** {n['reason']}",
                f"- **Customer impact:** {n['customerImpact']}",
                f"- **Plan and timeline:** {p['summary']}",
                f"- **New risks:** {x['newRisksSummary']}",
                f"- **Assessor:** {n.get('assessorName', 'none')}",
                f"- **Related vulnerability:** {n.get('relatedVulnerability', 'none')}",
                f"- **Approver:** {x['approver']['name']}, {x['approver']['title']}",
                f"- **FedRAMP ID:** {x['fedrampId']}",
                f"- **Record and security impact analysis:** {x['record']}", ""]
    out.append("_Source of truth: the signed `significant-change-notifications.json`, each entry in FedRAMP's "
               "SCN schema. Rules: SCN-CSO-INF, SCN-CSO-HRM, SCN-CSO-HIS, SCN-CSO-NOM._")
    return "\n".join(out)


def render_atom(doc):
    """The notification mechanism (SCN-CSO-NOM): one entry per notification."""
    ns = "http://www.w3.org/2005/Atom"
    ET.register_namespace("", ns)
    feed = ET.Element(f"{{{ns}}}feed")

    def sub(parent, tag, text=None, **attrs):
        e = ET.SubElement(parent, f"{{{ns}}}{tag}", attrs)
        if text is not None:
            e.text = text
        return e

    sub(feed, "title", "samaydlette.com: Significant Change Notifications")
    sub(feed, "id", BASE + FEED_NAME)
    sub(feed, "link", rel="self", href=BASE + FEED_NAME)
    sub(feed, "link", rel="alternate", type="application/json", href=BASE + JSON_NAME)
    sub(feed, "updated", doc["emitted_at"])
    sub(sub(feed, "author"), "name", "samaydlette.com")
    for n in doc["notifications"]:
        x, p = n["providerExtensions"], n["planAndTimeline"]
        e = sub(feed, "entry")
        sub(e, "title", f"{x['scnId']} ({n['changeType']}): {n['changeDescription']}")
        sub(e, "id", f"{BASE}{JSON_NAME}#{x['scnId']}")
        sub(e, "updated", f"{p.get('plannedCompletion') or p['plannedStart']}T00:00:00Z")
        sub(e, "link", rel="alternate", href=x["record"])
        sub(e, "summary", f"Status: {x['status']} Reason: {n['reason']} Customer impact: {n['customerImpact']}")
    ET.indent(feed)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(feed, encoding="unicode") + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scn-register", default=str(SCN_DIR / "scn-register.csv"))
    ap.add_argument("--ksi-signal", default="ksi-signal.json")
    ap.add_argument("--output", default=JSON_NAME)
    ap.add_argument("--md-output", default="significant-change-notifications.md")
    ap.add_argument("--atom-output", default=FEED_NAME)
    a = ap.parse_args(argv)
    try:
        signal_id = json.loads(Path(a.ksi_signal).read_text())["signal_id"]
    except (OSError, ValueError, KeyError) as e:
        _fail(f"no signal_id from {a.ksi_signal} ({e})")
    doc = build(read_register(a.scn_register), signal_id, datetime.now(timezone.utc), _commit())
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    Path(a.md_output).write_text(render_markdown(doc) + "\n")
    Path(a.atom_output).write_text(render_atom(doc))
    print(f"significant-change-notifications: {len(doc['notifications'])} notifications")
    return 0


if __name__ == "__main__":
    sys.exit(main())
