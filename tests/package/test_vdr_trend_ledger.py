"""The RA-5(6) vuln trend ledger accumulates, and the deploy must not clobber it.

`website/.well-known/vdr-trend.json` is the one artifact that is BOTH committed
(as a seed) and published (as an accumulating ledger). The deploy's
`aws s3 sync website/ --delete` therefore uploaded the one-point seed over the
live ledger on every run, a few hundred lines before the trend step fetched
"the published ledger" and appended to it. The ledger was permanently pinned at
two points -- the seed and today -- for three months.

Two guards here:

  1. The builder genuinely accumulates (so a regression in the upsert is caught
     directly rather than inferred from the published file months later).
  2. The workflow excludes the ledger from the content sync, which runs after
     the ledger is published and would otherwise overwrite it with the seed.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

REPO = Path(__file__).resolve().parents[2]
BUILDER = REPO / "scripts" / "package" / "build-vdr-trend.py"
WORKFLOW = REPO / ".github" / "workflows" / "deploy-with-opa.yml"
LEDGER_KEY = ".well-known/vdr-trend.json"


# --- the builder accumulates ------------------------------------------------

def write_report(path, date, **summary):
    path.write_text(json.dumps({
        "system_id": "urn:test:sys",
        "emitted_at": f"{date}T10:00:00+00:00",
        "summary": {"unique_cves": 0, "unique_cves_open": 0, "blocking": 0,
                    "kev": 0, "by_pain": {}, "total_findings": 0,
                    "risk_accepted": 0, **summary},
    }))


def run_builder(report, trend):
    subprocess.run([sys.executable, str(BUILDER), "--report", str(report),
                    "--trend", str(trend)], check=True, capture_output=True)
    return json.loads(trend.read_text())


def test_successive_runs_append_rather_than_replace(tmp_path):
    trend = tmp_path / "trend.json"
    for day in ("2026-05-08", "2026-05-09", "2026-05-10"):
        report = tmp_path / "r.json"
        write_report(report, day)
        out = run_builder(report, trend)
    assert [p["date"] for p in out["points"]] == ["2026-05-08", "2026-05-09", "2026-05-10"]


def test_same_day_upserts_instead_of_duplicating(tmp_path):
    trend, report = tmp_path / "trend.json", tmp_path / "r.json"
    write_report(report, "2026-05-08", risk_accepted=15)
    run_builder(report, trend)
    write_report(report, "2026-05-08", risk_accepted=13)
    out = run_builder(report, trend)
    assert [p["date"] for p in out["points"]] == ["2026-05-08"]
    assert out["points"][0]["risk_accepted"] == 13


def test_a_point_reads_the_renamed_summary_and_an_old_one_alike(tmp_path):
    # The report's summary renamed total_findings to open_findings and split
    # risk_accepted into risk_accepted_findings + suppressed_checks; the trend
    # point reads both shapes alike.
    trend, report = tmp_path / "trend.json", tmp_path / "r.json"
    report.write_text(json.dumps({
        "system_id": "urn:test:sys", "emitted_at": "2026-05-09T10:00:00+00:00",
        "summary": {"unique_cves": 0, "unique_cves_open": 0, "blocking": 0, "kev": 0, "by_pain": {},
                    "open_findings": 2, "risk_accepted_findings": 22, "suppressed_checks": 3}}))
    p = run_builder(report, trend)["points"][0]
    assert (p["open_findings"], p["risk_accepted"]) == (2, 25)
    write_report(report, "2026-05-10", total_findings=2, risk_accepted=25)
    p = run_builder(report, trend)["points"][-1]
    assert (p["open_findings"], p["risk_accepted"]) == (2, 25)


def test_an_old_point_is_renamed_for_what_it_counts(tmp_path):
    # total_findings and by_pain counted open findings only; a point written
    # under those names is renamed on load, so the series has one shape.
    trend, report = tmp_path / "trend.json", tmp_path / "r.json"
    trend.write_text(json.dumps({"points": [{"date": "2026-05-08", "total_findings": 4,
                                             "by_pain": {"N1": 4}, "risk_accepted": 15}]}))
    write_report(report, "2026-05-09", open_findings=1, by_pain={"N2": 1})
    out = run_builder(report, trend)
    assert out["schema_version"] == "2.0.0"
    old, new = out["points"]
    assert (old["open_findings"], old["open_by_pain"], old["risk_accepted"]) == (4, {"N1": 4}, 15)
    assert (new["open_findings"], new["open_by_pain"]) == (1, {"N2": 1})
    for p in out["points"]:
        assert not {"total_findings", "by_pain"} & set(p)


def test_starting_from_a_seed_preserves_the_seed(tmp_path):
    """The exact live shape: a one-point seed plus today must give two points.

    This is what the published ledger looked like every day for three months.
    It is correct behaviour for ONE run -- the bug was that every run started
    from the seed again.
    """
    trend, report = tmp_path / "trend.json", tmp_path / "r.json"
    trend.write_text(json.dumps({"points": [{"date": "2026-05-08", "open_cves": 0}]}))
    write_report(report, "2026-08-06")
    out = run_builder(report, trend)
    assert [p["date"] for p in out["points"]] == ["2026-05-08", "2026-08-06"]


# --- the deploy must not overwrite the published ledger ---------------------

def sync_step_body():
    wf = yaml.safe_load(WORKFLOW.read_text())
    for job in wf["jobs"].values():
        for step in job.get("steps", []):
            if "aws s3 sync website/" in (step.get("run") or ""):
                return step["run"]
    pytest.fail("no step running `aws s3 sync website/` was found")


def test_content_sync_excludes_the_accumulating_ledger():
    """Without this exclusion the sync replaces the live ledger with the seed.

    Either the specific key or the whole prefix satisfies the invariant; the
    prefix form is what ships, and it also closes the --delete window on every
    other published artifact.
    """
    body = sync_step_body()
    assert f'--exclude "{LEDGER_KEY}"' in body or '--exclude ".well-known/*"' in body, (
        f"`aws s3 sync website/ ... --delete` must not touch {LEDGER_KEY}; the "
        "published object is the source of truth for this file and the sync "
        "would otherwise overwrite it with the committed seed."
    )


# The summary's field set for each report_version. A change to the summary's
# fields must add a new version here and bump report_version in
# build-vdr-report.py, so a reader can tell the shapes apart.
SUMMARY_FIELDS = {
    "3.0.0": {"blocking", "by_pain", "dispositioned_findings", "kev", "lapsed_dispositions", "ledger_carried_forward",
              "ledger_newly_detected", "open_findings", "risk_accepted_findings", "suppressed_checks", "unique_cves",
              "unique_cves_open", "unmatched_dispositions", "unmatched_mitigations", "unresolved_components"},
}


def summary_mismatch(report):
    """None when the report's summary has exactly its version's fields; else why not."""
    want = SUMMARY_FIELDS.get(report.get("report_version"))
    if want is None:
        return f"report_version {report.get('report_version')!r} has no recorded summary shape"
    got = set(report.get("summary", {}))
    return None if got == want else f"summary differs from {report['report_version']}: {sorted(got ^ want)}"


def test_the_summary_has_exactly_the_fields_of_its_version():
    golden = json.loads((REPO / "tests" / "system" / "fixtures" / "triage" / "golden-report.json").read_text())["report"]
    assert summary_mismatch(golden) is None


def test_a_renamed_summary_field_without_a_new_version_is_caught():
    golden = json.loads((REPO / "tests" / "system" / "fixtures" / "triage" / "golden-report.json").read_text())["report"]
    renamed = {**golden, "summary": {("total_findings" if k == "open_findings" else k): v
                                     for k, v in golden["summary"].items()}}
    assert "total_findings" in summary_mismatch(renamed)
    assert "no recorded summary shape" in summary_mismatch({**golden, "report_version": "2.0.0"})
