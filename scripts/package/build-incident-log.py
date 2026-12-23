#!/usr/bin/env python3
# =============================================================================
# INCIDENT LOG  (CR26 IEC-CSO-EFR, IEC-CSO-EFI, IEC-CSO-DPR)
# =============================================================================
# Publishes data/incidents.json: each incident, whether it is a FedRAMP
# Reportable Incident and why, and its Incident Rating. A reportable incident
# is rated at the rules' default (N5) until an estimate is recorded.
#
# Each entry says who stands behind it. `drafted_by` alone is a draft and is
# published as one; the evaluation is the operator's once `decided_by` and
# `decided_on` are added. Each entry also shows how many days after detection it
# was decided, or drafted when nobody has decided it.
#
# Fail-closed. The build stops on:
#   - an entry with no evaluation, or an evaluation with no reason;
#   - an estimate whose rating is not the one the rules' scale gives;
#   - an entry naming a CVE that none of its decision records covers;
#   - times out of order or in the future;
#   - a decision record about a GuardDuty finding that no incident entry covers.
#     An undecided finding already fails the vulnerability gate, so every new
#     GuardDuty finding ends in both a decision and an evaluation.
#
# It writes a log, not the reports IEC-CSO-IIR, OIR and FIR ask for, and it
# sends nothing to anyone.
#
#   build-incident-log.py --incidents ../data/incidents.json --decisions ../data/system/decisions.json \
#       --ksi-signal ksi-signal.json
# =============================================================================

import argparse
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "system"))
import _decisions  # noqa: E402
import _frr  # noqa: E402
import _redact  # noqa: E402
import _rules  # noqa: E402
from _common import commit as _commit, fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
INCIDENTS = REPO / "data" / "incidents.json"
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"
DRAFT = "draft, awaiting the operator"
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

REQUIRED = {"id", "title", "occurred_on", "detected_on", "detection_source", "decision_records",
            "evaluation", "estimates"}
OPTIONAL = {"drafted_by", "decided_by", "decided_on"}
EVALUATION = {"evaluated_at", "reportable", "reason"}
ESTIMATE = {"estimated_at", "rating", "customer_effect", "agencies", "reason"}


def _fail(msg):
    raise SystemExit(f"::error::incident log: {msg} (fail-closed)")


def _keys(obj, required, optional, where):
    if not isinstance(obj, dict) or required - set(obj) or set(obj) - required - optional:
        have = set(obj) if isinstance(obj, dict) else set()
        _fail(f"{where}: missing {sorted(required - have)}, unknown {sorted(have - required - optional)}")


def _text(value, where):
    if not isinstance(value, str) or not value.strip():
        _fail(f"{where} must be a non-empty string")


def _day(value, where):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        _fail(f"{where} must be a date (YYYY-MM-DD), got {value!r}")


def _time(value, where):
    try:
        t = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        _fail(f"{where} must be a timestamp, got {value!r}")
    if t.tzinfo is None:
        _fail(f"{where} needs a UTC offset")
    return t.astimezone(timezone.utc)


def _check_incident(inc, decisions, scale, now):
    where = str(inc.get("id")) if isinstance(inc, dict) else "an entry"
    _keys(inc, REQUIRED, OPTIONAL, where)
    for k in ("id", "title", "detection_source"):
        _text(inc[k], f"{where}.{k}")
    if not isinstance(inc["decision_records"], list) or not all(isinstance(x, str) for x in inc["decision_records"]):
        _fail(f"{where}.decision_records must be a list of DEC-NNN")
    if not re.fullmatch(r"INC-\d{4}-\d{3}", inc["id"]):
        _fail(f"{where}: the id must be INC-YYYY-NNN")
    unknown = [d for d in inc["decision_records"] if d not in decisions]
    if unknown:
        _fail(f"{where} names decision records that do not exist: {unknown}")
    known = {v.upper() for d in inc["decision_records"] for v in decisions[d]["applies_to"].get("vuln_ids", [])}
    invented = sorted({c.upper() for c in CVE.findall(json.dumps(inc))} - known)
    if invented:
        _fail(f"{where} names {invented}, which none of its decision records covers")

    occurred, detected = _day(inc["occurred_on"], f"{where}.occurred_on"), _day(inc["detected_on"], f"{where}.detected_on")
    ev = inc["evaluation"]
    _keys(ev, EVALUATION, set(), f"{where}.evaluation")
    if not isinstance(ev["reportable"], bool):
        _fail(f"{where}.evaluation.reportable must be true or false")
    _text(ev["reason"], f"{where}.evaluation.reason")
    evaluated = last = _time(ev["evaluated_at"], f"{where}.evaluation.evaluated_at")
    if not occurred <= detected <= evaluated.date():
        _fail(f"{where}: occurred, detected and evaluated are out of order")

    if not isinstance(inc["estimates"], list):
        _fail(f"{where}.estimates must be a list")
    if inc["estimates"] and not ev["reportable"]:
        _fail(f"{where} is not a FedRAMP Reportable Incident, so it carries no Incident Rating")
    for i, e in enumerate(inc["estimates"]):
        w = f"{where}.estimates[{i}]"
        _keys(e, ESTIMATE, set(), w)
        at = _time(e["estimated_at"], f"{w}.estimated_at")
        if at < last:
            _fail(f"{w} is before the evaluation or the estimate before it")
        last = at
        want = scale.get((str(e["customer_effect"]), str(e["agencies"])))
        if want is None:
            _fail(f"{w}: customer_effect and agencies must be one of {sorted(scale)}")
        if type(e["rating"]) is not int or e["rating"] != want:
            _fail(f"{w}: a likely {e['customer_effect']} effect on {e['agencies']} is N{want} under IEC-CSO-EFI, "
                  f"not {e['rating']!r}")
        _text(e["reason"], f"{w}.reason")

    if ("decided_by" in inc) != ("decided_on" in inc):
        _fail(f"{where}: decided_by and decided_on go together")
    if "decided_by" in inc:
        if inc["decided_by"] != _frr.OPERATOR:
            _fail(f"{where}: only the operator decides an evaluation")
        decided = _day(inc["decided_on"], f"{where}.decided_on")
        if not last.date() <= decided <= now.date():
            _fail(f"{where}: decided_on is before its latest evaluation or estimate, or in the future")
    elif "drafted_by" not in inc:
        _fail(f"{where} says neither who drafted it nor who decided it")
    if "drafted_by" in inc:
        _text(inc["drafted_by"], f"{where}.drafted_by")
    if last > now:
        _fail(f"{where} records a time in the future")


def _about_guardduty(rec):
    return (any(v.startswith("guardduty-") for v in rec["applies_to"].get("vuln_ids", []))
            or "guardduty" in str((rec.get("source") or {}).get("detector", "")).lower())


def validate(reg, decisions, now, rules_dir=_rules.RULES_DIR):
    """`reg` when every entry is complete and honest about itself. `decisions` is
    {DEC id: record}."""
    _keys(reg, {"schema", "notice", "incidents"}, {"$comment"}, "the register")
    if reg["schema"] != "incidents/1" or not isinstance(reg["incidents"], list) or not reg["incidents"]:
        _fail("the register is not an incidents/1 document with at least one entry")
    _text(reg["notice"], "notice")
    scale = _rules.incident_rating_scale(rules_dir)
    for inc in reg["incidents"]:
        _check_incident(inc, decisions, scale, now)
    ids = [i["id"] for i in reg["incidents"]]
    if len(ids) != len(set(ids)):
        _fail("two entries share an id")
    for i in reg["incidents"]:
        found = [d for d in i["decision_records"] if _about_guardduty(decisions[d])]
        if len(found) > 1:
            _fail(f"{i['id']} covers {len(found)} GuardDuty findings ({', '.join(found)}); each needs its own evaluation")
    covered = {d for i in reg["incidents"] for d in i["decision_records"]}
    bare = sorted(d for d, r in decisions.items() if _about_guardduty(r) and d not in covered)
    if bare:
        _fail(f"no incident entry evaluates the GuardDuty finding decided in {', '.join(bare)} (IEC-CSO-EFR)")
    return reg


def rating(inc, default):
    """The Incident Rating history, latest last, or None when not reportable."""
    ev = inc["evaluation"]
    if not ev["reportable"]:
        return None
    history = [{"from": ev["evaluated_at"], "rating": f"N{default}",
                "basis": "default until estimated (IEC-CSO-DPR)"}]
    history += [{"from": e["estimated_at"], "rating": f"N{e['rating']}",
                 "basis": f"estimated (IEC-CSO-EFI): likely {e['customer_effect']} customer effect on "
                          f"{'1 agency' if e['agencies'] == 'one' else 'more than 1 agency'}. {e['reason']}"}
                for e in inc["estimates"]]
    return {"current": history[-1]["rating"], "history": history}


def build(reg, signal_id, now, commit, rules_dir=_rules.RULES_DIR):
    default = _rules.default_incident_rating(rules_dir)
    entries = []
    for inc in reg["incidents"]:
        ev = inc["evaluation"]
        done = date.fromisoformat(inc["decided_on"]) if "decided_on" in inc else _time(ev["evaluated_at"], "").date()
        late = (done - date.fromisoformat(inc["detected_on"])).days
        entries.append({
            **{k: inc[k] for k in ("id", "title", "occurred_on", "detected_on", "detection_source", "decision_records")},
            "state": "decided" if "decided_by" in inc else DRAFT,
            **{k: inc.get(k) for k in ("drafted_by", "decided_by", "decided_on")},
            "evaluation": {**ev, "days_after_detection": late},
            "rating": rating(inc, default),
        })
    return {
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),
        "signal_id": signal_id,
        "emitted_at": now.isoformat(),
        "commit": commit,
        "notice": reg["notice"],
        "rules": _rules.pin(rules_dir),
        "summary": {"entries": len(entries), "reportable": sum(e["evaluation"]["reportable"] for e in entries),
                    "awaiting_operator": sum(e["state"] == DRAFT for e in entries)},
        "incidents": entries,
    }


def render_markdown(doc):
    s = doc["summary"]
    out = ["# Incident log", "",
           f"_Built {doc['emitted_at']} from commit `{doc['commit']}`, inventory `{doc['signal_id']}`._", "",
           doc["notice"], "",
           f"- **Entries:** {s['entries']} ({s['reportable']} marked as FedRAMP Reportable Incidents)",
           f"- **Awaiting the operator's decision:** {s['awaiting_operator']} of {len(doc['incidents'])}", ""]
    for e in doc["incidents"]:
        ev = e["evaluation"]
        out += [f"## {e['id']}: {e['title']}", ""]
        n = ev["days_after_detection"]
        after = f"{n} day{'' if n == 1 else 's'} after detection"
        decided = e["state"] == "decided"
        state = (f"decided by {e['decided_by']} on {e['decided_on']}, {after}" if decided
                 else f"**{e['state']}** (drafted by: {e['drafted_by']})")
        answer = ("" if decided else "proposed ") + ("yes" if ev["reportable"] else "no")
        out += [f"- **State:** {state}",
                f"- **Occurred:** {e['occurred_on']}. **Detected:** {e['detected_on']}, by {e['detection_source']}",
                f"- **Evaluation written:** {ev['evaluated_at']}" + ("" if decided else f", {after}"),
                f"- **FedRAMP Reportable Incident:** {answer}. {ev['reason']}"]
        if e["rating"]:
            out.append(f"- **Incident Rating:** {e['rating']['current']}")
            out += [f"  - {h['rating']} from {h['from']}: {h['basis']}" for h in e["rating"]["history"]]
        if e["decision_records"]:
            out.append(f"- **Decision records:** {', '.join(e['decision_records'])}")
        out.append("")
    out.append("_Source of truth: the signed `incident-reports.json`. Rules: IEC-CSO-EFR, IEC-CSO-EFI, IEC-CSO-DPR._")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="The incident log (IEC-CSO-EFR).")
    ap.add_argument("--incidents", default=str(INCIDENTS))
    ap.add_argument("--decisions", default=str(_decisions.DEFAULT_PATH))
    ap.add_argument("--ksi-signal", default="ksi-signal.json")
    ap.add_argument("--output", default="incident-reports.json")
    ap.add_argument("--md-output", default="incident-reports.md")
    a = ap.parse_args(argv)
    try:
        reg = json.loads(Path(a.incidents).read_text())
        signal_id = json.loads(Path(a.ksi_signal).read_text())["signal_id"]
    except (OSError, ValueError, KeyError) as e:
        _fail(f"cannot read the register or the signal_id ({e})")
    now = datetime.now(timezone.utc)
    validate(reg, _decisions.records(_decisions.load(a.decisions)), now)
    doc = build(reg, signal_id, now, _commit())
    text, md = json.dumps(doc, indent=2) + "\n", render_markdown(doc) + "\n"
    _redact.refuse_private(text, "incident log")
    Path(a.output).write_text(text)
    Path(a.md_output).write_text(md)
    print(f"incident-reports: {doc['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
