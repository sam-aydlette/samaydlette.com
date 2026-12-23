#!/usr/bin/env python3
"""The monthly vulnerability detection and response activity report (VER-TFR-MHR, VER-RPT-HLO, VER-RPT-PER).

Every VDR build, by a deploy or the nightly, adds itself to the calendar month (UTC): which scanners, feeds and live
checks it ran and what they returned. The month's earlier builds come from the published report, whose signature the
workflow verified. When the month turns, the finished month is closed and kept for twelve months. Writes
vdr-monthly.json and its human-readable rendering, vdr-monthly.md.

What it promises, each held by a test:

- every activity type is stated in every report, with "none" when there was none; a detection feed this file does not
  know stops the build, so a new scanner cannot go unreported;
- a run is counted once: builds by their workflow run ID, and the scans that run elsewhere (ZAP, the runtime checks) by
  their own time;
- a day with no build, a month with no report and an input that could not be read are stated, never left out;
- the first report starts a history only when none was published: if the published package manifest lists this
  report but it could not be fetched, the build stops. The site answers 404 for a refused read as well as for a
  missing file, so a 404 alone does not prove a first run.

Two things can be missed and never overcounted: only the latest ZAP scan and runtime check are published, so one
replaced between two builds is not seen; and a build that finishes while a deploy is publishing can be left out.

Fails closed on a missing or malformed input. Stdlib only, apart from the runtime signal's signature check.
"""

import argparse
import importlib.util
import json
import os
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "lib"))
sys.path.insert(0, str(HERE.parent / "system"))
import _decisions  # noqa: E402
from _common import fedramp_id, run_url  # noqa: E402

REPO_ROOT = HERE.parents[1]
SYSTEM_PROFILE = REPO_ROOT / "data" / "system-profile.json"
ACTIVITY_REGISTER = REPO_ROOT / "data" / "package" / "vdr-activities.json"
SCHEMA_VERSION = "1.0.0"
OUT = "vdr-monthly.json"
KEEP_MONTHS = 12

# Every activity type, in the order the report states them.
PIPELINE = {
    "software-composition": "Software composition analysis (Grype, Dependabot)",
    "infrastructure-as-code": "Infrastructure-as-code scanning (Checkov; the OPA policy gate on deploys)",
    "cloud-findings": "AWS detection services (Inspector, IAM Access Analyzer, Security Hub, GuardDuty)",
    "threat-intelligence": "Threat intelligence feeds (CISA KEV, FIRST EPSS)",
    "dynamic-scan": "Dynamic scan of the public site (OWASP ZAP, unauthenticated)",
    "runtime-checks": "Runtime checks of live resources against policy",
    "live-validation": "Live validation (AWS against the inventory; on the nightly, served pages, GitHub settings and the "
                       "secure configuration guide)",
}
OUTSIDE = {
    "vulnerability-disclosure": "Vulnerability disclosure program: reports received",
    "bug-bounty": "Bug bounty program",
    "penetration-test": "Penetration testing",
    "independent-assessment": "Independent assessment",
}
# The detection gate's feeds (scripts/system/detection-gate.py): activity type, and what the count counts. The previous
# report is an input to the build, not an activity.
FEEDS = {
    "grype": ("software-composition", "matches"),
    "dependabot": ("software-composition", "open alerts"),
    "checkov": ("infrastructure-as-code", "results"),
    "inspector": ("cloud-findings", "findings"),
    "access-analyzer": ("cloud-findings", "findings"),
    "security-hub": ("cloud-findings", "findings"),
    "guardduty": ("cloud-findings", "findings"),
    "kev": ("threat-intelligence", "catalog entries"),
    "epss": ("threat-intelligence", "scores"),
    "previous-vdr": None,
}
# The nightly's live checks, by the command run-gates.sh records.
NIGHTLY_CHECKS = {"pages": "served pages", "github": "GitHub settings", "scg": "secure configuration guide"}
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
ACTIVITY_KEYS = {"kind", "date", "performed_by", "summary", "recorded_by"}


def _fail(msg):
    raise SystemExit(f"::error::monthly vulnerability report: {msg} (fail-closed)")


def _read(path, what):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _fail(f"{what} {path} is unreadable ({exc.__class__.__name__})")
    if not isinstance(doc, dict):
        _fail(f"{what} {path} is not a JSON object")
    return doc


def _time(value, where):
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        _fail(f"{where}: {value!r} is not an ISO 8601 time")
    if t.tzinfo is None:
        _fail(f"{where}: {value!r} has no time zone")
    return t.astimezone(timezone.utc)


# --- months ---------------------------------------------------------------------------

def _next(month):
    first = date.fromisoformat(month + "-01")
    return (first + timedelta(days=32)).strftime("%Y-%m")


def _months(start, end):
    """Every month from `start` up to but not including `end`."""
    out = []
    while start < end:
        out.append(start)
        start = _next(start)
    return out


def _in(value, month):
    return isinstance(value, str) and value[:7] == month


# --- what this build ran ------------------------------------------------------------------

def _check(activity, tool, result, count=None, unit=None):
    return {"activity": activity, "tool": tool, "result": result, "count": count, "unit": unit}


def build_checks(vdr, handoff, source, policy_results, gate_results):
    """The scanners, feeds and live checks this build ran, from the records they left."""
    detection = (vdr.get("methodology") or {}).get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("feeds"), list) or not detection["feeds"]:
        _fail("the VDR report records no detection inputs")
    by_tool = {}
    for f in detection["feeds"]:
        if f.get("feed") not in FEEDS:
            _fail(f"detection feed {f.get('feed')!r} has no activity type; add it to FEEDS")
        if FEEDS[f["feed"]] is None:
            continue
        activity, unit = FEEDS[f["feed"]]
        c = by_tool.setdefault(f["feed"], _check(activity, f["feed"], "ok", 0, unit))
        c["count"] += f.get("count") or 0
        if f.get("status") != "ok":
            c["result"] = "failed"
    checks = list(by_tool.values())
    checks.append(_check("live-validation", "AWS inventory", "ok" if "a" in (handoff.get("held") or []) else "not run"))
    if source == "deploy":
        results = (policy_results or {}).get("results")
        if not isinstance(results, list) or not results:
            _fail("the deploy's policy gate left no results")
        checks.append(_check("infrastructure-as-code", "OPA policy gate", "ok",
                             sum(1 for r in results if not r.get("compliant")), "noncompliant results"))
    else:
        seen = {r.get("run", "").rsplit(" ", 1)[-1]: r.get("result") for r in gate_results or []}
        checks += [_check("live-validation", tool, {"pass": "ok", "fail": "failed"}.get(seen.get(run), "not run"))
                   for run, tool in NIGHTLY_CHECKS.items()]
    return checks


def zap_scan(collected):
    """The latest ZAP scan the collector read, or None when it had none."""
    scans = collected.get("scans")
    if not isinstance(scans, dict) or "zap" not in scans:
        _fail("the collected findings do not say whether a ZAP scan was read")
    z = scans["zap"]
    if z is None or not z.get("generated_at"):
        return None
    return {"activity": "dynamic-scan", "tool": "zap", "at": _time(z["generated_at"], "ZAP scan").isoformat(),
            "result": "ok", "count": z["alerts"], "unit": "alert types"}


def runtime_check(signal):
    """The latest runtime check, or None when its signature did not verify."""
    if not signal["verified"]:
        print(f"::warning::monthly vulnerability report: no runtime check counted: {signal['reason']}")
        return None
    bad = sum(1 for v in signal["validations"] if v.get("result") != "pass")
    return {"activity": "runtime-checks", "tool": "runtime emitter",
            "at": _time(signal["emitted_at"], "runtime signal").isoformat(),
            "result": "ok" if signal["validations"] else "failed", "count": bad, "unit": "checks not passing"}


# --- the register of outside activity --------------------------------------------------------

def load_activities(path=ACTIVITY_REGISTER):
    doc = _read(path, "activity register")
    programs, acts = doc.get("programs"), doc.get("activities")
    if doc.get("schema") != "vdr-activities/1" or not isinstance(programs, dict) or not isinstance(acts, list):
        _fail(f"{path} is not a vdr-activities/1 register")
    if set(programs) != set(OUTSIDE):
        _fail(f"{path}: programs must state exactly {sorted(OUTSIDE)}")
    for kind, p in programs.items():
        if not isinstance(p, dict) or not isinstance(p.get("exists"), bool) or not str(p.get("note") or "").strip():
            _fail(f"{path}: {kind} needs exists (true or false) and a note")
    for i, a in enumerate(acts):
        if not isinstance(a, dict) or set(a) != ACTIVITY_KEYS or not all(isinstance(v, str) and v.strip() for v in a.values()):
            _fail(f"{path}: activity {i} must have exactly {sorted(ACTIVITY_KEYS)}, each filled in")
        if a["kind"] not in programs or not programs[a["kind"]]["exists"]:
            _fail(f"{path}: activity {i} is a {a['kind']!r}, which the register says does not exist here")
        try:
            date.fromisoformat(a["date"])
        except ValueError:
            _fail(f"{path}: activity {i} has no valid date")
    return doc


# --- one month -----------------------------------------------------------------------------

def overview(month, runs, observed, register):
    """One row per activity type. Pipeline rows come from the month's builds, outside rows from the register."""
    rows = []
    for activity, title in PIPELINE.items():
        mine = [(r["at"], c) for r in runs for c in r["checks"] if c["activity"] == activity and c["result"] != "not run"]
        mine += [(o["at"], o) for o in observed if o["activity"] == activity]
        unread = sum(1 for r in runs for c in r["checks"] if c["activity"] == activity and c["result"] == "not run")
        latest = {c["tool"]: c for _, c in sorted(mine, key=lambda x: x[0])}
        times = {at for at, _ in mine}
        rows.append({
            "activity": activity, "title": title, "times": len(times), "last_at": max(times, default=None),
            "failed": sum(1 for _, c in mine if c["result"] == "failed"), "not_run": unread,
            "latest": [f"{t}: " + (c["result"] if c["count"] is None or c["result"] != "ok" else f"{c['count']} {c['unit']}")
                       for t, c in sorted(latest.items())],
            "summary": f"{len(times)} time(s)" if times else
                       f"none seen; {unread} run(s) could not read a result" if unread else "none this period"})
    return rows + outside(month, register)


def outside(month, register):
    rows = []
    for kind, title in OUTSIDE.items():
        mine = [a for a in register["activities"] if a["kind"] == kind and _in(a["date"], month)]
        p = register["programs"][kind]
        rows.append({"activity": kind, "title": title, "program_exists": p["exists"], "note": p["note"], "times": len(mine),
                     "last_at": max((a["date"] for a in mine), default=None),
                     "latest": [f"{a['date']}: {a['summary']} ({a['performed_by']})" for a in mine],
                     "summary": f"{len(mine)} recorded" if mine else
                                "none recorded this period" if p["exists"] else "none this period"})
    return rows


def coverage(month, runs, started, until, trend_days):
    """The days of the month with a build, and the ones without. Days before the first report are counted apart: they
    are not gaps in this report, and it does not describe them."""
    first = date.fromisoformat(month + "-01")
    begin = max(first, started.date())
    covered = {r["at"][:10] for r in runs}
    days = [(begin + timedelta(days=i)).isoformat() for i in range((until - begin).days + 1)]
    before = [(first + timedelta(days=i)).isoformat() for i in range((begin - first).days)]
    return {"from": begin.isoformat(), "to": until.isoformat(), "days": len(days),
            "days_with_a_run": sum(1 for d in days if d in covered),
            "days_without_a_run": [d for d in days if d not in covered],
            "before_first_report": {"days": len(before), "days_with_a_vdr_report": sum(1 for d in before if d in trend_days)}}


def response(month, history):
    recs = (history.get("activeVulnerabilities") or []) + \
           [a["vulnerabilityDetail"] for a in history.get("acceptedVulnerabilities") or []]
    recs = list({r["providerTrackingId"]: r for r in recs}.values())
    return {"detected": sum(1 for r in recs if _in(r["detection"]["detectedAt"], month)),
            "evaluated": sum(1 for r in recs if _in(r["evaluationCompletedAt"], month)),
            "impact_reduced": sum(1 for r in recs for e in r.get("painReductionEvents") or [] if _in(e["reducedAt"], month)),
            "no_longer_reported": sum(1 for r in recs
                                      if _in((r.get("providerExtensions") or {}).get("noLongerReportedAt"), month))}


def decisions(month, register):
    return {"recorded": sorted(r["id"] for r in register["decisions"] if _in(r.get("decided_on"), month)),
            "closed": sorted(r["id"] for r in register["decisions"] if _in(r.get("closed_on"), month))}


def open_findings(month, trend):
    """Open findings when the month began and at its last build, from the trend ledger."""
    pts = [p for p in trend["points"] if p["date"][:7] <= month]
    before = [p for p in pts if p["date"][:7] < month]
    during = [p for p in pts if p["date"][:7] == month]
    start = before[-1] if before else during[0] if during else None
    end = during[-1] if during else None
    return {k: {"date": p["date"], "open": p["open_findings"]} if p else None for k, p in (("start", start), ("end", end))}


def describe(month, status, runs, observed, started, until, ctx):
    """One month's record, from its builds and this build's inputs."""
    observed = [o for o in observed if _in(o["at"], month)]
    return {"month": month, "status": status, "runs": len(runs),
            "coverage": coverage(month, runs, started, until, {p["date"] for p in ctx["trend"]["points"]}),
            "overview": overview(month, runs, observed, ctx["activities"]),
            "response": response(month, ctx["history"]), "decisions": decisions(month, ctx["decisions"]),
            "open_findings": open_findings(month, ctx["trend"])}


# --- the report ----------------------------------------------------------------------------

def verify_complete(doc, what):
    """Refuse a report that leaves out a month. Each month since the first report is there, finished or marked as
    having no report, and `missing_months` names exactly the marked ones."""
    try:
        started, current = _time(doc["reporting_started"], what), doc["current"]["month"]
        kept = [p["month"] for p in doc["previous_months"]]
        marked = [p["month"] for p in doc["previous_months"] if p["status"] == "no report"]
        ok = isinstance(doc["runs"], list) and isinstance(doc["observed"], list) and bool(MONTH_RE.match(current))
        missing = doc["missing_months"]
    except (KeyError, TypeError):
        _fail(f"{what} is not a monthly report")
    if not ok:
        _fail(f"{what} is not a monthly report")
    expected = _months(started.strftime("%Y-%m"), current)[-KEEP_MONTHS:][::-1]
    if kept != expected:
        _fail(f"{what} leaves out a month without saying so: it holds {kept}, and {expected} are due")
    if marked != missing:
        _fail(f"{what} does not name its months without a report: {marked} are marked, {missing} are named")
    return doc


def build(ctx, checks, seen, previous, *, run_id, source, now):
    """`ctx` holds this build's inputs; `seen` the ZAP scan and runtime check it read (None for one it could not)."""
    vdr = ctx["vdr"]
    month = now.strftime("%Y-%m")
    if (ctx["history"].get("providerExtensions") or {}).get("vdrReportId") != vdr.get("report_id") or not vdr.get("report_id"):
        _fail("the vulnerability history was not built from this VDR report")
    pts = ctx["trend"].get("points")
    if not pts or pts[-1]["date"] != (vdr.get("emitted_at") or "")[:10] \
            or pts[-1]["open_findings"] != (vdr.get("summary") or {}).get("open_findings"):
        _fail("the trend ledger's last point is not this VDR report's")
    started, runs, observed, finished = now, [], [], []
    if previous is not None:
        verify_complete(previous, "the published monthly report")
        started, then = _time(previous["reporting_started"], "reporting_started"), previous["current"]["month"]
        if _time(previous["emitted_at"], "emitted_at") > now:
            _fail("the published monthly report is from the future")
        runs, observed, finished = previous["runs"], previous["observed"], previous["previous_months"]

    # A run rebuilt twice replaces its own entry.
    runs = [r for r in runs if r["id"] != run_id]
    known = {(o["tool"], o["at"]) for o in observed}
    observed = observed + [o for o in seen.values() if o and (o["tool"], o["at"]) not in known]

    if previous is not None and then < month:
        last = date.fromisoformat(_next(then) + "-01") - timedelta(days=1)
        closed = [describe(then, "finished", runs, observed, started, last, ctx)]
        closed += [{"month": m, "status": "no report"} for m in _months(_next(then), month)]
        finished = (closed[::-1] + finished)[:KEEP_MONTHS]
        runs = []
    # The registers are the whole record, so one entered late still lands in its month.
    for p in finished:
        if p["status"] == "finished":
            p["decisions"] = decisions(p["month"], ctx["decisions"])
            p["overview"] = [r for r in p["overview"] if r["activity"] in PIPELINE] + outside(p["month"], ctx["activities"])

    checks = checks + [_check(a, t, "not run") for a, t in (("dynamic-scan", "zap"), ("runtime-checks", "runtime emitter"))
                       if seen[t] is None]
    runs = runs + [{"id": run_id, "url": run_url(), "source": source, "at": now.replace(microsecond=0).isoformat(),
                    "vdr_report_id": vdr["report_id"], "checks": checks}]
    observed = [o for o in observed if _in(o["at"], month)]
    doc = {
        "schema_version": SCHEMA_VERSION,
        "rules": ["VER-TFR-MHR", "VER-RPT-HLO", "VER-RPT-PER"],
        "fedramp_id": ctx["fedramp_id"],
        "ksi_signal_id": vdr.get("ksi_signal_id"),
        "vdr_report_id": vdr["report_id"],
        "emitted_at": now.isoformat(),
        "reporting_started": started.isoformat(),
        "current": describe(month, "month to date", runs, observed, started, now.date(), ctx),
        "previous_months": finished,
        "missing_months": [p["month"] for p in finished if p["status"] == "no report"],
        "runs": runs,
        "observed": observed,
    }
    return verify_complete(doc, "this report")


# --- the rendering ---------------------------------------------------------------------------

def _cell(v):
    return str(v).replace("|", "\\|").replace("\n", " ")


def _ranges(days):
    """['2026-12-01', '2026-12-02', '2026-12-05'] -> '2026-12-01 to 2026-12-02, 2026-12-05'."""
    out = []
    for d in days:
        if out and date.fromisoformat(d) - date.fromisoformat(out[-1][1]) == timedelta(days=1):
            out[-1][1] = d
        else:
            out.append([d, d])
    return ", ".join(a if a == b else f"{a} to {b}" for a, b in out)


def render_month(p):
    if p["status"] == "no report":
        return [f"## {p['month']}: no report", "",
                "**No build ran in this month, so nothing is known about its activity.**", ""]
    c, r, d, o = p["coverage"], p["response"], p["decisions"], p["open_findings"]
    gaps = c["days_without_a_run"]
    out = [f"## {p['month']}: {p['status']}", "",
           f"- Covers {c['from']} to {c['to']} (UTC): {p['runs']} runs, on {c['days_with_a_run']} of {c['days']} days.",
           f"- Days with no completed run: {'**' + _ranges(gaps) + '**' if gaps else 'none'}."]
    if c["before_first_report"]["days"]:
        b = c["before_first_report"]
        out.append(f"- The month's first {b['days']} day(s) came before this report began, so their scans and checks are not listed. "
                   f"The trend ledger shows a VDR report on {b['days_with_a_vdr_report']} of them.")
    out += ["", "### Detection activity", "", "| Activity | This period | Last | Failed | Not run or not readable | Latest result |",
            "|---|---|---|---|---|---|"]
    for row in p["overview"]:
        what = row["summary"] + (f". {row['note']}" if "note" in row else "")
        out.append(f"| {_cell(row['title'])} | {_cell(what)} | {(row['last_at'] or 'none')[:16]} | {row.get('failed', '')} | "
                   f"{row.get('not_run', '')} | {_cell('; '.join(row['latest']) or 'none')} |")

    def ids(x):
        return f"{len(x)}" + (f" ({', '.join(x)})" if x else "")

    def at(x):
        return f"{x['open']} on {x['date']}" if x else "not recorded"
    out += ["", "### Response activity", "",
            f"- Findings first detected: {r['detected']}; evaluated: {r['evaluated']} (false positives included)",
            f"- Findings no longer reported: {r['no_longer_reported']}; impact reductions: {r['impact_reduced']}",
            f"- Decisions recorded: {ids(d['recorded'])}; closed: {ids(d['closed'])}",
            f"- Open findings at the start: {at(o['start'])}; at the last run: {at(o['end'])}", ""]
    return out


def render(doc):
    out = ["# Monthly vulnerability detection and response activity", "",
           f"- **Built:** {doc['emitted_at']}",
           f"- **Reporting began:** {doc['reporting_started']}",
           f"- **Months with no report:** {', '.join(doc['missing_months']) or 'none'}",
           "- **Source of truth:** the signed `vdr-monthly.json`; this is its rendering.", "",
           "One section per calendar month (UTC), newest first, always in this format. A run is a deploy or nightly build "
           "that completed; one that failed a check adds nothing here. For ZAP and the runtime checks only the latest result "
           "is published, so one replaced between two runs is not counted. The findings themselves are in "
           "[vdr-report.md](vdr-report.md).", ""]
    for p in [doc["current"], *doc["previous_months"]]:
        out += render_month(p)
    return "\n".join(out).rstrip() + "\n"


def _runtime(path, now):
    spec = importlib.util.spec_from_file_location("vdr_report_for_monthly", HERE / "build-vdr-report.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_runtime_signal(path, now=now)


def _gate_results(path):
    p = Path(path)
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()] if p.is_file() else []


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", choices=("deploy", "nightly"), required=True)
    ap.add_argument("--vdr", default="vdr-report.json")
    ap.add_argument("--history", default="vdr-history.json", help="this build's (build-cr26-vdr.py)")
    ap.add_argument("--trend", default="vdr-trend.json", help="this build's (build-vdr-trend.py)")
    ap.add_argument("--decisions", default=None)
    ap.add_argument("--activities", default=str(ACTIVITY_REGISTER))
    ap.add_argument("--collected", default=str(REPO_ROOT / "build" / "system" / "findings.json"))
    ap.add_argument("--live", default=str(REPO_ROOT / "build" / "system" / "reconcile-system.json"),
                    help="the system reconciliation gate's hand-off")
    ap.add_argument("--runtime-signal", default="ksi-signal-runtime.json")
    ap.add_argument("--policy-results", default="validations.json", help="the deploy's policy gate")
    ap.add_argument("--gate-results", default="../system-results/gate-results.jsonl", help="the nightly's system checks")
    ap.add_argument("--previous", default="vdr-monthly-previous.json", help="the published report, signature verified; absent when it is not published")
    ap.add_argument("--published-manifest", default="published-manifest.json", help="the published package manifest, signature verified; absent when it is not published")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID"))
    ap.add_argument("--out-dir", default=".")
    a = ap.parse_args(argv)
    if not a.run_id:
        _fail("no run ID (set GITHUB_RUN_ID or pass --run-id)")
    now = datetime.now(timezone.utc)

    previous = _read(a.previous, "the published monthly report") if Path(a.previous).exists() else None
    if previous is None:
        listed = []
        if Path(a.published_manifest).exists():
            listed = _read(a.published_manifest, "the published package manifest").get("artifacts", [])
        else:
            print("::warning::monthly vulnerability report: no package manifest is published either")
        if any(e.get("path") == f".well-known/{OUT}" for e in listed):
            _fail(f"the published manifest lists {OUT}, but it could not be fetched; refusing to start its history again")
        print("Monthly vulnerability report: first publication; its history starts now.")
    ctx = {"vdr": _read(a.vdr, "VDR report"), "history": _read(a.history, "vulnerability history"),
           "trend": _read(a.trend, "trend ledger"), "decisions": _decisions.load(a.decisions),
           "activities": load_activities(a.activities), "fedramp_id": fedramp_id(SYSTEM_PROFILE)}
    checks = build_checks(ctx["vdr"], _read(a.live, "live reconciliation result"), a.source,
                          _read(a.policy_results, "policy gate results") if a.source == "deploy" else None,
                          _gate_results(a.gate_results) if a.source == "nightly" else None)
    seen = {"zap": zap_scan(_read(a.collected, "collected findings")),
            "runtime emitter": runtime_check(_runtime(a.runtime_signal, now))}
    doc = build(ctx, checks, seen, previous, run_id=a.run_id, source=a.source, now=now)
    out = Path(a.out_dir)
    (out / OUT).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    (out / OUT.replace(".json", ".md")).write_text(render(doc), encoding="utf-8")
    cur = doc["current"]
    for m in doc["missing_months"]:
        print(f"::warning::monthly vulnerability report: no report exists for {m}")
    print(f"Monthly vulnerability report {cur['month']}: {cur['runs']} run(s); days without one: "
          f"{_ranges(cur['coverage']['days_without_a_run']) or 'none'}; {len(doc['previous_months'])} earlier month(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
