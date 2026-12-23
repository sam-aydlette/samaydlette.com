"""The monthly vulnerability activity report (scripts/package/build-vdr-monthly.py).

VER-TFR-MHR: a human-readable report in one format, for each calendar month. VER-RPT-HLO: an overview of every activity
type, with none where there was none. VER-RPT-PER: everything since the previous report, and a gap shows as a gap.
"""

import copy
import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import deploy_workflows
import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_vdr_monthly", REPO / "scripts" / "package" / "build-vdr-monthly.py")
mo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mo)

FEEDS = [{"feed": f, "file": "x.json", "status": "ok", "count": 2} for f in mo.FEEDS] + \
        [{"feed": "grype", "file": "y.json", "status": "ok", "count": 3}]
DECISIONS = {"decisions": [{"id": "DEC-001", "decided_on": "2027-01-05"}, {"id": "DEC-002", "closed_on": "2027-01-06"},
                           {"id": "DEC-003", "decided_on": "2026-12-30"}]}
LIVE = {"held": ["a", "i"]}
GATES = [{"run": f"scripts/system/run-gates.sh {n}", "result": "pass"} for n in ("detection", "pages", "github", "scg")]


def t(day, hour=8):
    return datetime.fromisoformat(f"{day}T{hour:02}:00:00+00:00")


def finding(tid, detected, gone=None):
    return {"providerTrackingId": tid, "detection": {"detectedAt": detected}, "evaluationCompletedAt": detected,
            "providerExtensions": {"noLongerReportedAt": gone} if gone else {}}


HISTORY = [finding("old", "2026-11-02T00:00:00+00:00", gone="2027-01-07T00:00:00+00:00"),
           finding("new", "2027-01-04T00:00:00+00:00")]


def inputs(now, feeds=FEEDS, **over):
    vdr = {"report_id": f"r-{now.isoformat()}", "ksi_signal_id": "sig-1", "emitted_at": now.isoformat(),
           "summary": {"open_findings": 1}, "methodology": {"detection": {"feeds": feeds}}}
    points = [{"date": "2026-12-01", "open_findings": 4}, {"date": now.date().isoformat(), "open_findings": 1}]
    return {"vdr": vdr, "trend": {"points": points}, "decisions": DECISIONS, "activities": mo.load_activities(),
            "history": {"activeVulnerabilities": HISTORY, "providerExtensions": {"vdrReportId": vdr["report_id"]}},
            "fedramp_id": "X", **over}


def observed(at, tool="runtime emitter", activity="runtime-checks"):
    return {"activity": activity, "tool": tool, "at": at, "result": "ok", "count": 0, "unit": "checks not passing"}


def run(now, previous=None, run_id=None, runtime="2027-01-10T03:00:00+00:00", zap=None, source="nightly", feeds=FEEDS, **over):
    ctx = inputs(now, feeds, **over)
    checks = mo.build_checks(ctx["vdr"], LIVE, source, {"results": [{"compliant": True}]}, GATES)
    seen = {"zap": zap, "runtime emitter": observed(runtime) if runtime else None}
    # Through JSON, as the published copy comes back.
    prev = json.loads(json.dumps(previous)) if previous else None
    return mo.build(ctx, checks, seen, prev, run_id=run_id or now.isoformat(), source=source, now=now)


def rows(period):
    return {r["activity"]: r for r in period["overview"]}


# --- VER-RPT-HLO: every activity, and none where there was none ---------------------------------

def test_every_activity_type_is_stated_with_none_where_there_was_none():
    # The runtime and ZAP results are readable, but both are from the month before.
    doc = run(t("2027-01-10"), runtime="2026-12-31T03:00:00+00:00", zap=observed("2026-12-28T07:23:00+00:00", "zap", "dynamic-scan"))
    r = rows(doc["current"])
    assert list(r) == [*mo.PIPELINE, *mo.OUTSIDE]
    assert r["software-composition"]["times"] == 1 and "grype: 5 matches" in r["software-composition"]["latest"]
    for quiet in ("dynamic-scan", "runtime-checks", "bug-bounty", "penetration-test", "independent-assessment"):
        assert r[quiet]["summary"] == "none this period" and r[quiet]["times"] == 0
    assert r["vulnerability-disclosure"]["summary"] == "none recorded this period"
    text = mo.render(doc)
    for title in (*mo.PIPELINE.values(), *mo.OUTSIDE.values()):
        assert f"| {title} |" in text


def test_the_detection_gate_and_the_report_know_the_same_feeds():
    spec = json.loads((REPO / "infrastructure" / "schemas" / "detection-feeds.json").read_text())
    assert set(spec["feeds"]) == set(mo.FEEDS)
    assert {f[0] for f in mo.FEEDS.values() if f} < set(mo.PIPELINE)


def test_a_scanner_the_report_does_not_know_stops_the_build():
    with pytest.raises(SystemExit, match="'new-scanner' has no activity type"):
        run(t("2027-01-10"), feeds=[*FEEDS, {"feed": "new-scanner", "status": "ok", "count": 0}])


def test_a_vdr_without_its_detection_inputs_stops_the_build():
    with pytest.raises(SystemExit, match="records no detection inputs"):
        run(t("2027-01-10"), feeds=[])


def test_a_failed_feed_and_an_unreadable_check_are_stated_not_read_as_none():
    feeds = [{**f, "status": "failed" if f["feed"] == "kev" else "ok"} for f in FEEDS]
    r = rows(run(t("2027-01-10"), feeds=feeds, runtime=None)["current"])
    assert r["threat-intelligence"]["failed"] == 1 and "kev: failed" in r["threat-intelligence"]["latest"]
    for unread in ("runtime-checks", "dynamic-scan"):
        assert r[unread]["not_run"] == 1 and r[unread]["summary"] == "none seen; 1 run(s) could not read a result"
    assert rows(run(t("2027-01-10"))["current"])["runtime-checks"]["not_run"] == 0


def test_an_unsigned_runtime_signal_is_not_counted_as_a_check():
    assert mo.runtime_check({"verified": False, "reason": "no", "emitted_at": "2027-01-10T03:00:00Z", "validations": [{}]}) is None
    got = mo.runtime_check({"verified": True, "emitted_at": "2027-01-10T03:00:00Z",
                            "validations": [{"result": "pass"}, {"result": "fail"}]})
    assert got["count"] == 1 and got["at"] == "2027-01-10T03:00:00+00:00"


def test_live_checks_come_from_the_gates_that_ran():
    vdr = inputs(t("2027-01-10"))["vdr"]
    bad = [{"run": "scripts/system/run-gates.sh pages", "result": "fail"}]
    got = {c["tool"]: c["result"] for c in mo.build_checks(vdr, {"held": []}, "nightly", None, bad)}
    assert (got["served pages"], got["GitHub settings"], got["AWS inventory"]) == ("failed", "not run", "not run")
    with pytest.raises(SystemExit, match="policy gate left no results"):
        mo.build_checks(vdr, LIVE, "deploy", {"results": []}, None)


def test_the_register_of_outside_activity_is_held_to_its_shape(tmp_path):
    good = json.loads(mo.ACTIVITY_REGISTER.read_text())
    entry = {"kind": "vulnerability-disclosure", "date": "2027-01-09", "performed_by": "a researcher", "summary": "test entry",
             "recorded_by": "t"}

    def load(doc):
        p = tmp_path / "a.json"
        p.write_text(json.dumps(doc))
        return mo.load_activities(p)
    reg = load({**good, "activities": [entry]})
    r = rows(run(t("2027-01-10"), activities=reg)["current"])["vulnerability-disclosure"]
    assert r["times"] == 1 and "2027-01-09: test entry (a researcher)" in r["latest"]
    without = {k: v for k, v in good["programs"].items() if k != "penetration-test"}
    for bad, why in (({**good, "activities": [{**entry, "kind": "penetration-test"}]}, "does not exist here"),
                     ({**good, "activities": [{**entry, "date": "last week"}]}, "no valid date"),
                     ({**good, "activities": [{**entry, "summary": ""}]}, "each filled in"),
                     ({**good, "programs": without}, "must state exactly")):
        with pytest.raises(SystemExit, match=why):
            load(bad)


# --- VER-RPT-PER: everything since the previous report ------------------------------------------

def test_runs_add_up_over_the_month_and_the_same_run_counts_once():
    first = run(t("2027-01-10"), run_id="100", zap=observed("2027-01-04T07:23:00+00:00", "zap", "dynamic-scan"))
    again = run(t("2027-01-10", 9), first, run_id="100", zap=observed("2027-01-04T07:23:00+00:00", "zap", "dynamic-scan"))
    assert again["current"]["runs"] == 1 and rows(again["current"])["software-composition"]["times"] == 1
    second = run(t("2027-01-11"), again, run_id="101", runtime="2027-01-11T03:00:00+00:00",
                 zap=observed("2027-01-04T07:23:00+00:00", "zap", "dynamic-scan"))
    r = rows(second["current"])
    assert second["current"]["runs"] == 2 and r["software-composition"]["times"] == 2
    assert r["runtime-checks"]["times"] == 2 and r["dynamic-scan"]["times"] == 1  # one weekly scan, seen by every build
    assert second["reporting_started"] == first["reporting_started"]


def test_response_activity_is_counted_in_its_month():
    doc = run(t("2027-01-10"))
    c = doc["current"]
    assert c["response"] == {"detected": 1, "evaluated": 1, "impact_reduced": 0, "no_longer_reported": 1}
    assert c["decisions"] == {"recorded": ["DEC-001"], "closed": ["DEC-002"]}
    assert c["open_findings"] == {"start": {"date": "2026-12-01", "open": 4}, "end": {"date": "2027-01-10", "open": 1}}
    assert "Decisions recorded: 1 (DEC-001); closed: 1 (DEC-002)" in mo.render(doc)


def test_days_without_a_run_are_listed():
    doc = run(t("2027-01-14"), run(t("2027-01-10")))
    c = doc["current"]["coverage"]
    assert c["days_without_a_run"] == ["2027-01-11", "2027-01-12", "2027-01-13"] and (c["days_with_a_run"], c["days"]) == (2, 5)
    assert c["before_first_report"] == {"days": 9, "days_with_a_vdr_report": 0}
    text = mo.render(doc)
    assert "**2027-01-11 to 2027-01-13**" in text and "first 9 day(s) came before this report began, so their scans" in text


def test_a_report_built_from_another_vdr_or_ledger_stops_the_build():
    now = t("2027-01-10")
    with pytest.raises(SystemExit, match="not built from this VDR"):
        run(now, history={"activeVulnerabilities": [], "providerExtensions": {"vdrReportId": "other"}})
    for points in ([], [{"date": "2027-01-09", "open_findings": 1}], [{"date": "2027-01-10", "open_findings": 2}]):
        with pytest.raises(SystemExit, match="last point is not this VDR"):
            run(now, trend={"points": points})


# --- VER-TFR-MHR: each month, in one format ------------------------------------------------------

def test_a_finished_month_is_closed_with_its_last_days_and_kept():
    dec = run(t("2026-12-29"), run(t("2026-12-28"), runtime="2026-12-28T03:00:00+00:00"), runtime="2026-12-29T03:00:00+00:00")
    jan = run(t("2027-01-01"), dec, runtime="2026-12-31T23:00:00+00:00")
    d = jan["previous_months"][0]
    assert (d["month"], d["status"], d["runs"]) == ("2026-12", "finished", 2)
    assert d["coverage"]["days_without_a_run"] == ["2026-12-30", "2026-12-31"]
    assert rows(d)["runtime-checks"]["times"] == 3 and rows(jan["current"])["runtime-checks"]["times"] == 0
    assert d["decisions"]["recorded"] == ["DEC-003"] and jan["current"]["runs"] == 1
    text = mo.render(jan)
    assert text.index("## 2027-01: month to date") < text.index("## 2026-12: finished")
    assert text.count("### Detection activity") == text.count("### Response activity") == 2
    # A record entered late still lands in its month.
    late = {"decisions": [*DECISIONS["decisions"], {"id": "DEC-004", "decided_on": "2026-12-31"}]}
    assert run(t("2027-01-02"), jan, decisions=late)["previous_months"][0]["decisions"]["recorded"] == ["DEC-003", "DEC-004"]


def test_a_month_with_no_report_is_flagged():
    doc = run(t("2027-03-02"), run(t("2026-12-28")))
    assert [(p["month"], p["status"]) for p in doc["previous_months"]] == \
        [("2027-02", "no report"), ("2027-01", "no report"), ("2026-12", "finished")]
    assert doc["missing_months"] == ["2027-02", "2027-01"]
    text = mo.render(doc)
    assert "**Months with no report:** 2027-02, 2027-01" in text and "## 2027-01: no report" in text
    assert run(t("2027-03-03"), doc)["missing_months"] == ["2027-02", "2027-01"]


def test_a_report_that_hides_a_missing_month_is_refused():
    doc = run(t("2027-03-02"), run(t("2026-12-28")))
    dropped = copy.deepcopy(doc)
    del dropped["previous_months"][1]
    with pytest.raises(SystemExit, match="leaves out a month without saying so"):
        run(t("2027-03-03"), dropped)
    with pytest.raises(SystemExit, match="does not name its months without a report"):
        mo.verify_complete({**doc, "missing_months": []}, "x")


def test_twelve_finished_months_are_kept():
    now, doc = t("2027-01-15"), None
    for _ in range(15):
        doc = run(now, doc)
        now = (now.replace(day=1) + timedelta(days=32)).replace(day=15)
    assert len(doc["previous_months"]) == 12 and doc["missing_months"] == [] and doc["current"]["month"] == "2028-03"


@pytest.mark.parametrize("bad", [{}, {"runs": None}, {"reporting_started": "2027-01-10"}])
def test_a_malformed_published_report_stops_the_build(bad):
    doc = {**run(t("2027-01-10")), **bad} if bad else {"schema_version": "1.0.0"}
    with pytest.raises(SystemExit, match="fail-closed"):
        run(t("2027-01-11"), doc)


# --- the command, and the first publication --------------------------------------------------------

@pytest.fixture
def cwd(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    ctx = inputs(now)
    for name, doc in (("vdr-report", ctx["vdr"]), ("vdr-history", ctx["history"]), ("vdr-trend", ctx["trend"]), ("live", LIVE),
                      ("findings", {"findings": [], "scans": {"zap": {"generated_at": now.isoformat(), "alerts": 0}}})):
        (tmp_path / f"{name}.json").write_text(json.dumps(doc))
    (tmp_path / "gates.jsonl").write_text("\n".join(map(json.dumps, GATES)))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    return tmp_path


ARGS = ["--source", "nightly", "--collected", "findings.json", "--live", "live.json", "--gate-results", "gates.jsonl", "--run-id", "7"]


def test_the_first_report_is_explicit_and_the_next_one_extends_it(cwd, capsys):
    (cwd / "published-manifest.json").write_text(json.dumps({"artifacts": [{"path": ".well-known/vdr-report.json"}]}))
    assert mo.main(ARGS) == 0
    assert "first publication" in capsys.readouterr().out
    doc = json.loads((cwd / "vdr-monthly.json").read_text())
    assert doc["fedramp_id"].endswith("NOT-A-REAL-FEDRAMP-ID") and doc["ksi_signal_id"] == "sig-1"
    assert rows(doc["current"])["dynamic-scan"]["latest"] == ["zap: 0 alert types"]  # a clean scan is still a scan
    assert (cwd / "vdr-monthly.md").read_text().startswith("# Monthly vulnerability detection and response activity")
    (cwd / "vdr-monthly.json").rename(cwd / "vdr-monthly-previous.json")
    assert mo.main([*ARGS[:-1], "8"]) == 0
    assert "first publication" not in capsys.readouterr().out
    assert len(json.loads((cwd / "vdr-monthly.json").read_text())["runs"]) == 2


def test_a_published_report_that_could_not_be_fetched_never_restarts_the_history(cwd):
    (cwd / "published-manifest.json").write_text(json.dumps({"artifacts": [{"path": ".well-known/vdr-monthly.json"}]}))
    with pytest.raises(SystemExit, match="refusing to start its history again"):
        mo.main(ARGS)
    assert not (cwd / "vdr-monthly.json").exists()


@pytest.mark.parametrize("gone", ["vdr-report", "vdr-history", "vdr-trend", "live", "findings"])
def test_a_missing_input_stops_the_build(cwd, gone):
    (cwd / f"{gone}.json").unlink()
    with pytest.raises(SystemExit, match="fail-closed"):
        mo.main(ARGS)
    assert not (cwd / "vdr-monthly.json").exists()


def test_a_build_with_no_run_id_is_refused(cwd):
    with pytest.raises(SystemExit, match="no run ID"):
        mo.main(ARGS[:-2])


def test_both_workflows_verify_the_published_report_then_build_and_sign():
    name = "Build and sign the monthly vulnerability activity report"
    deploy = [s for s in deploy_workflows.steps(deploy_workflows.PACKAGE) if s.get("name") == name]
    nightly = [s for s in deploy_workflows.refresh_steps(deploy_workflows.PACKAGE) if s.get("name") == name]
    for steps, source in ((deploy, "deploy"), (nightly, "nightly")):
        assert len(steps) == 1
        lines = [x for x in steps[0]["run"].splitlines() if x]
        assert [bool(re.search(p, x)) for p, x in zip(
            ("set -euo pipefail", "fetch-verified.sh vdr-monthly ", "fetch-verified.sh package-manifest ",
             f"build-vdr-monthly.py --source {source}$", "vdr-monthly.bundle vdr-monthly.json$"), lines, strict=True)] == [True] * 5
