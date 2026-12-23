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
# Each finished adaptive change also states when its notice was due and when it
# was given (SCN-ADP-NTF). The given date is carried from the previous published
# file. A notice published as late keeps that result and its dates, whatever the
# register says later. If the published file cannot be read, the build stops
# unless the published manifest shows there never was one. Because this file is
# the notice, it can never list one as overdue; check-scn-deadlines.py finds those.
#
#   build-scn.py --scn-register ../docs/scn/scn-register.csv --ksi-signal ksi-signal.json \
#     --previous previous-scn.json --published-manifest published-manifest.json     # both signature verified
# =============================================================================

import argparse
import csv
import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _fedramp_schema as fs  # noqa: E402
import _rules  # noqa: E402
from _common import commit as _commit, fedramp_id  # noqa: E402
from _ocr_calendar import add_business_days  # noqa: E402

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


ON_TIME, LATE, NOT_DUE = "on time", "late", "not yet due"
NOTICE_METHOD = (
    "SCN-ADP-NTF: notice is due {n} business days after an adaptive change finishes. A notice counts as given on "
    "the UTC date of the first build published here that shows the change as finished. Where that build is not "
    "known, the date is a day by which the notice is known to have been published, so it may have been given "
    "earlier. Business days are Monday to Friday; federal holidays are not skipped, so a due date can be "
    "earlier than FedRAMP's count but never later. Notifications were first published on 2026-12-18. Before that, "
    "changes were recorded only in the public repository, which is not counted as notice here. A notice "
    "published as late stays late, on the dates it was judged by, if the change's finish date is edited later. A change that "
    "finished but is not recorded as finished cannot be seen by this check.")


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"
FIRST_NOTICES = REPO / "data" / "package" / "scn-first-notices.json"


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
    if row["status"].strip().lower().startswith("closed") and not finish:
        _fail(f"{sid} is closed with no date_finished, so its notice has no due date (SCN-ADP-NTF)")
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


def _day(value, where):
    try:
        return date.fromisoformat(value[:10])
    except (TypeError, ValueError):
        _fail(f"{where}: {value!r} is not a date")


def load_first_notices(path=FIRST_NOTICES):
    """{scn id: (date given, evidence)} for the notices given before this file carried the dates."""
    try:
        doc = json.loads(Path(path).read_text())
        if doc["schema"] != "scn-first-notices/1":
            raise ValueError("not scn-first-notices/1")
        return {i: (_day(d["given"], path), f"published by the deploy of commit {d['commit'][:7]}")
                for d in doc["deploys"] for i in d["scn_ids"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"{path}: {e}")


def load_published(path):
    """The published file, which the caller has already verified."""
    try:
        doc = json.loads(Path(path).read_text())
        notes = {n["providerExtensions"]["scnId"]: n for n in doc["notifications"]}
        if not notes:
            raise ValueError("no notifications")
        return {"commit": doc["commit"], "emitted": _day(doc["emitted_at"], path), "notes": notes}
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"{path} is not a published notifications file: {type(e).__name__} {e}")


def _none_published(manifest):
    """Stop unless the published manifest shows no notifications were ever published. The site answers 404 for a
    refused read too, so a missing file alone would date every notice again."""
    try:
        listed = {e["path"] for e in json.loads(Path(manifest).read_text())["artifacts"]}
        if not listed:
            raise ValueError("it lists nothing")
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"the published notifications could not be fetched, and no manifest shows there are none ({e})")
    if f".well-known/{JSON_NAME}" in listed:
        _fail(f"the published manifest lists {JSON_NAME}, but it could not be fetched; refusing to date notices again")


def given_in(published, sid, finish):
    """(date, evidence) of the notice in the published file, or None when it holds none. A notification that does
    not show the change as finished, or that was given before this finish date, is not notice of it."""
    n = (published or {"notes": {}})["notes"].get(sid)
    if not n or not n["planAndTimeline"].get("plannedCompletion"):
        return None
    notice = n["providerExtensions"].get("notice")
    if notice:
        got = (_day(notice.get("given"), f"published {sid}"), notice.get("evidence"))
    else:  # published before the file carried notice dates
        got = (published["emitted"], f"published by the deploy of commit {str(published['commit'])[:7]}")
    return got if got[0] >= finish else None


def notice(n, given):
    """What a finished change's notification says of its own timing. `given` is (date, evidence)."""
    finish = date.fromisoformat(n["planAndTimeline"]["plannedCompletion"])
    due = add_business_days(finish, _rules.adaptive_notice_business_days())
    return {"rule": "SCN-ADP-NTF", "finished": finish.isoformat(), "due": due.isoformat(), "given": given[0].isoformat(),
            "result": ON_TIME if given[0] <= due else LATE, "evidence": given[1]}


def published_late(published, sid, first):
    """The notice the published file holds for this change, when it was late; judged on the published finish date
    if the file is from before it carried notices."""
    n = (published or {"notes": {}})["notes"].get(sid)
    if not n:
        return None
    t = n["providerExtensions"].get("notice")
    finish = n["planAndTimeline"].get("plannedCompletion")
    if not t and finish and n["changeType"] == "Adaptive":
        known = (first or {}).get(sid)
        if not known or known[0] < date.fromisoformat(finish):
            known = given_in(published, sid, date.fromisoformat(finish))
        t = notice(n, known) if known else None
    return t if t and t.get("result") == LATE else None


def _add_notices(notes, now, commit, published, first):
    gone = sorted(set((published or {"notes": {}})["notes"]) - {n["providerExtensions"]["scnId"] for n in notes})
    if gone:
        _fail(f"published notifications are missing from the register: {gone}; rows are never deleted (SCN-CSO-HIS)")
    today = (now.astimezone(timezone.utc).date(), f"published by the deploy of commit {str(commit)[:7]}")
    for n in notes:
        x, finish = n["providerExtensions"], n["planAndTimeline"].get("plannedCompletion")
        late = published_late(published, x["scnId"], first)
        if late:
            x["notice"] = late
            continue
        if n["changeType"] != "Adaptive":
            continue
        if not finish:
            x["notice"] = {"rule": "SCN-ADP-NTF", "result": NOT_DUE}
            continue
        known = (first or {}).get(x["scnId"])
        if not known or known[0] < date.fromisoformat(finish):
            known = given_in(published, x["scnId"], date.fromisoformat(finish))
        x["notice"] = notice(n, known or today)


def _sort_key(n):
    p = n["planAndTimeline"]
    return (p.get("plannedCompletion") or p["plannedStart"], n["providerExtensions"]["scnId"])


def build(rows, signal_id, now, commit, scn_dir=SCN_DIR, published=None, first=None):
    fid = fedramp_id(SYSTEM_PROFILE)
    notes = [n for n in (notification(r, fid, scn_dir) for r in rows) if n]
    notes.sort(key=_sort_key, reverse=True)
    ids = [n["providerExtensions"]["scnId"] for n in notes]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        _fail(f"duplicate SCN ids: {dupes}")
    _add_notices(notes, now, commit, published, first)
    results = Counter(n["providerExtensions"]["notice"]["result"] for n in notes if "notice" in n["providerExtensions"])
    return {
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),
        "signal_id": signal_id,
        "emitted_at": now.isoformat(),
        "commit": commit,
        "notification_mechanism": MECHANISM,  # SCN-CSO-NOM
        "retention": RETENTION,  # SCN-CSO-HIS
        "adaptive_notices": {"method": NOTICE_METHOD.format(n=_rules.adaptive_notice_business_days()),
                             "counts": {k: results[k] for k in (ON_TIME, LATE, NOT_DUE)}},  # SCN-ADP-NTF
        "notifications": notes,
    }


def _notice_line(x):
    t = x["notice"]
    if "due" not in t:
        return f"- **Notice (SCN-ADP-NTF):** {t['result']}: the change is not finished"
    return f"- **Notice (SCN-ADP-NTF):** {t['result']}. Finished {t['finished']}, due {t['due']}, given {t['given']} ({t['evidence']})"


def render_markdown(doc):
    a = doc["adaptive_notices"]
    out = ["# Significant Change Notifications", "",
           f"_{len(doc['notifications'])} notifications. Built {doc['emitted_at']} from commit "
           f"`{doc['commit']}`, inventory `{doc['signal_id']}`._", "",
           doc["notification_mechanism"], "", doc["retention"], "",
           "**Notices of adaptive changes:** " + ", ".join(f"{v} {k}" for k, v in a["counts"].items())
           + f". {a['method']}", ""]
    for n in doc["notifications"]:
        x, p = n["providerExtensions"], n["planAndTimeline"]
        out += [f"## {x['scnId']}: {n['changeDescription']}", "",
                f"- **Type:** {n['changeType']}. {n['changeTypeExplanation']}",
                f"- **Status:** {x['status']}",
                f"- **Started / finished:** {p['plannedStart']} / {p.get('plannedCompletion', 'not yet')}",
                *([_notice_line(x)] if "notice" in x else []),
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
    ap.add_argument("--previous", help="the published file, already verified")
    ap.add_argument("--published-manifest", help="the published package manifest, already verified")
    ap.add_argument("--output", default=JSON_NAME)
    ap.add_argument("--md-output", default="significant-change-notifications.md")
    ap.add_argument("--atom-output", default=FEED_NAME)
    a = ap.parse_args(argv)
    try:
        signal_id = json.loads(Path(a.ksi_signal).read_text())["signal_id"]
    except (OSError, ValueError, KeyError) as e:
        _fail(f"no signal_id from {a.ksi_signal} ({e})")
    published = None
    if a.previous and Path(a.previous).exists():
        published = load_published(a.previous)
    elif a.previous:
        _none_published(a.published_manifest)
    doc = build(read_register(a.scn_register), signal_id, datetime.now(timezone.utc), _commit(),
                published=published, first=load_first_notices())
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    Path(a.md_output).write_text(render_markdown(doc) + "\n")
    Path(a.atom_output).write_text(render_atom(doc))
    print(f"significant-change-notifications: {len(doc['notifications'])} notifications; "
          f"adaptive notices {doc['adaptive_notices']['counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
