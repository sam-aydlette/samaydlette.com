"""SCN-ADP-NTF: notice of an adaptive change within 10 business days after it finishes.

The build (scripts/package/build-scn.py) publishes when each notice was due and given; the daily check
(scripts/package/check-scn-deadlines.py) fails when a finished change's notice is overdue and unpublished."""

import csv
import importlib.util
import io
import json
import subprocess
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / "package" / file)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


deadlines = _load("check_scn_deadlines", "check-scn-deadlines.py")
scn = deadlines.scn


def row(n=1, finished="2026-12-01", **over):
    r = {"scn_id": f"SCN-TEST-00{n}", "assessor_name": "N/A (no assessor)", "related_vulnerability": "None",
         "scn_type": "adaptive", "categorization_rationale": "why", "short_description": "a change",
         "reason_for_change": "because", "customer_impact": "none", "plan_and_timeline": "one PR",
         "new_risks_summary": "none", "approver_name": "Operator", "approver_title": "Owner", "status": "Open",
         "date_initiated": "2026-12-01", "date_finished": finished}
    return {**r, **over}


@pytest.fixture
def scn_dir(tmp_path):
    for n in (1, 2):
        (tmp_path / f"SCN-TEST-00{n}-record.md").write_text("# record\n")
    return tmp_path


def build(scn_dir, rows, on, published=None, commit="abcdef0123", **kw):
    return scn.build(rows, "sig", datetime.fromisoformat(on + "T12:00:00+00:00"), commit, scn_dir,
                     published=published, **kw)


def published(tmp_path, doc):
    path = tmp_path / "published.json"
    path.write_text(json.dumps(doc))
    return scn.load_published(path)


def notice(doc, i=0):
    return doc["notifications"][i]["providerExtensions"]["notice"]


# --- what the build publishes -------------------------------------------------

@pytest.mark.parametrize("on, result", [("2026-12-15", "on time"), ("2026-12-16", "late")])
def test_a_notice_is_on_time_until_the_tenth_business_day(scn_dir, on, result):
    n = notice(build(scn_dir, [row()], on))
    assert (n["due"], n["given"], n["result"]) == ("2026-12-15", on, result)


def test_an_unfinished_change_is_not_yet_due(scn_dir):
    assert notice(build(scn_dir, [row(finished="")], "2026-12-16"))["result"] == "not yet due"


def test_a_late_notice_stays_late_and_an_on_time_one_keeps_its_date(tmp_path, scn_dir):
    rows = [row(1, "2026-11-02"), row(2, "2026-12-15")]
    first = build(scn_dir, rows, "2026-12-16")
    again = build(scn_dir, rows, "2027-03-01", published(tmp_path, first), commit="fffffff")
    assert [n["providerExtensions"]["notice"] for n in again["notifications"]] == \
           [n["providerExtensions"]["notice"] for n in first["notifications"]]
    assert again["adaptive_notices"]["counts"] == {"on time": 1, "late": 1, "not yet due": 0}


def test_notice_that_a_change_is_open_is_not_notice_that_it_finished(tmp_path, scn_dir):
    was_open = published(tmp_path, build(scn_dir, [row(finished="")], "2026-12-01"))
    assert notice(build(scn_dir, [row()], "2026-12-16", was_open))["result"] == "late"


def test_a_file_published_before_notice_dates_existed_gives_its_own_date(tmp_path, scn_dir):
    old = build(scn_dir, [row()], "2026-12-10", commit="1234567890")
    del old["notifications"][0]["providerExtensions"]["notice"]
    n = notice(build(scn_dir, [row()], "2026-12-23", published(tmp_path, old)))
    assert (n["given"], n["evidence"]) == ("2026-12-10", "published by the deploy of commit 1234567")


@pytest.mark.parametrize("edit", [{"date_finished": "2026-12-14"}, {"date_finished": "2026-12-22"},
                                  {"date_finished": ""}, {"scn_type": "transformative"}])
@pytest.mark.parametrize("had_notice", [True, False])
def test_editing_the_register_does_not_turn_a_late_notice_on_time(tmp_path, scn_dir, edit, had_notice):
    first = build(scn_dir, [row()], "2026-12-16")
    late = dict(notice(first))
    if not had_notice:  # as published before the file carried notices
        del first["notifications"][0]["providerExtensions"]["notice"]
    again = build(scn_dir, [row(**edit)], "2026-12-23", published(tmp_path, first))
    assert notice(again) == late and (late["finished"], late["result"]) == ("2026-12-01", "late")
    assert again["adaptive_notices"]["counts"]["late"] == 1
    # The check does not call the edited change overdue once the edit is published.
    assert deadlines.check([row(**edit)], published(tmp_path, again), date(2027, 3, 1), scn_dir) == ([], [])


def _cli(tmp_path, manifest):
    (tmp_path / "ks.json").write_text('{"signal_id": "s"}')
    if manifest is not None:
        (tmp_path / "manifest.json").write_text(manifest)
    return scn.main(["--ksi-signal", str(tmp_path / "ks.json"), "--previous", str(tmp_path / "absent.json"),
                     "--published-manifest", str(tmp_path / "manifest.json"), "--output", str(tmp_path / "o.json"),
                     "--md-output", str(tmp_path / "o.md"), "--atom-output", str(tmp_path / "o.atom")])


@pytest.mark.parametrize("manifest, why", [
    ('{"artifacts": [{"path": ".well-known/significant-change-notifications.json"}]}', "refusing to date notices again"),
    (None, "no manifest shows there are none"), ("{}", "no manifest shows"), ('{"artifacts": []}', "lists nothing")])
def test_a_refused_read_of_the_published_file_stops_the_build(tmp_path, manifest, why):
    """The site answers 404 for a refused read, which fetch-verified.sh reports as not published."""
    with pytest.raises(SystemExit, match=why):
        _cli(tmp_path, manifest)
    assert not (tmp_path / "o.json").exists()


def test_a_manifest_without_notifications_allows_the_first_publication(tmp_path):
    assert _cli(tmp_path, '{"artifacts": [{"path": ".well-known/ksi-signal.json"}]}') == 0


def test_a_published_notification_dropped_from_the_register_fails(tmp_path, scn_dir):
    before = published(tmp_path, build(scn_dir, [row(1), row(2)], "2026-12-16"))
    with pytest.raises(SystemExit, match="missing from the register.*SCN-TEST-002"):
        build(scn_dir, [row(1)], "2026-12-17", before)


def test_a_closed_change_with_no_finish_date_fails(scn_dir):
    with pytest.raises(SystemExit, match="closed with no date_finished"):
        build(scn_dir, [row(finished="", status="Closed 2026-12-02, verified")], "2026-12-16")


def test_the_markdown_shows_each_notice(scn_dir):
    md = scn.render_markdown(build(scn_dir, [row(1), row(2, "")], "2026-12-16"))
    assert "late. Finished 2026-12-01, due 2026-12-15, given 2026-12-16 (published by the deploy of commit abcdef0)" in md
    assert "not yet due: the change is not finished" in md and "0 on time, 1 late, 1 not yet due" in md


def test_the_deadline_is_the_rules_own(tmp_path):
    assert scn._rules.adaptive_notice_business_days() == 10
    with pytest.raises(SystemExit):
        scn._rules.adaptive_notice_business_days(tmp_path)


# --- the notices given before the file carried dates ------------------------------

def test_the_changes_recorded_late_are_published_as_late():
    doc = scn.build(scn.read_register(scn.SCN_DIR / "scn-register.csv"), "sig", datetime.now(timezone.utc), "abc",
                    first=scn.load_first_notices())
    late = {n["providerExtensions"]["scnId"] for n in doc["notifications"]
            if n["providerExtensions"].get("notice", {}).get("result") == "late"}
    assert {f"SCN-2026-0{n}" for n in range(51, 66)} <= late


def _git(*args):
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)


def test_the_first_notice_dates_match_git():
    seen = set()
    for d in json.loads(scn.FIRST_NOTICES.read_text())["deploys"]:
        if any(_git("cat-file", "-e", f"{d[k]}^{{commit}}").returncode for k in ("commit", "confirmed_in")):
            pytest.skip("this clone does not hold the commits")
        register = csv.DictReader(io.StringIO(_git("show", f"{d['commit']}:docs/scn/scn-register.csv").stdout))
        finished = {r["scn_id"] for r in register if r["date_finished"].strip()}
        assert set(d["scn_ids"]) == finished - seen
        seen |= finished
        for c in (d["commit"], d["confirmed_in"]):
            when = datetime.fromisoformat(_git("log", "-1", "--format=%cI", c).stdout.strip())
            assert when.astimezone(timezone.utc).date().isoformat() == d["given"]


# --- the daily check ----------------------------------------------------------

def test_an_overdue_unpublished_notice_fails(tmp_path, scn_dir, monkeypatch, capsys):
    monkeypatch.setattr(deadlines.scn, "SCN_DIR", scn_dir)
    monkeypatch.setattr(deadlines.check, "__defaults__", (scn_dir,))
    register = tmp_path / "register.csv"
    with register.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row()))
        w.writeheader()
        w.writerows([row(1), row(2)])
    path = tmp_path / "published.json"
    path.write_text(json.dumps(build(scn_dir, [row(1)], "2026-12-02")))
    args = ["--scn-register", str(register), "--published", str(path), "--today"]
    assert deadlines.main([*args, "2026-12-15"]) == 0
    assert "Not yet due: SCN-TEST-002" in capsys.readouterr().out
    assert deadlines.main([*args, "2026-12-16"]) == 1
    out = capsys.readouterr().out
    assert "SCN notice overdue: SCN-TEST-002" in out and "SCN-TEST-001" not in out


def test_a_change_still_published_as_open_is_overdue(tmp_path, scn_dir):
    was_open = published(tmp_path, build(scn_dir, [row(finished="")], "2026-12-01"))
    overdue, _ = deadlines.check([row()], was_open, date(2026, 12, 16), scn_dir)
    assert len(overdue) == 1


def test_a_notice_published_late_is_not_still_overdue(tmp_path, scn_dir):
    late = published(tmp_path, build(scn_dir, [row()], "2026-12-20"))
    assert deadlines.check([row()], late, date(2027, 1, 5), scn_dir) == ([], [])


@pytest.mark.parametrize("text", [None, "", "{}", '{"notifications": []}',
                                  '{"commit": "a", "emitted_at": "soon", "notifications": [{"providerExtensions": {"scnId": "x"}}]}'])
def test_a_missing_or_unreadable_published_file_fails(tmp_path, text):
    path = tmp_path / "p.json"
    if text is not None:
        path.write_text(text)
    with pytest.raises(SystemExit) as e:
        deadlines.main(["--published", str(path)])
    assert "::error::" in str(e.value)


def test_the_check_runs_daily_on_verified_notifications_with_read_access_only():
    wf = yaml.safe_load((WORKFLOWS / "scn-deadlines.yml").read_text())
    [job] = wf["jobs"].values()
    assert wf["permissions"] == {"contents": "read"} and "permissions" not in job
    assert wf[True]["schedule"][0]["cron"].endswith("* * *")
    runs = [s.get("run", "") for s in job["steps"]]
    assert "fetch-verified.sh significant-change-notifications published-scn.json" in runs[-3]
    assert job["steps"][-2]["name"] == "Check SCN deadlines" and "--published published-scn.json" in runs[-2]
    # Both checks report, whichever fails first.
    assert "_frr.py --overdue" in runs[-1] and job["steps"][-1]["if"] == "always()"
    assert not any("continue-on-error" in s for s in [job, *job["steps"]])


def test_the_build_reads_the_verified_published_file():
    text = (WORKFLOWS / "package-build.yml").read_text()
    fetch = text.index('fetch-verified.sh significant-change-notifications previous-scn.json "${PACKAGE_SIGNER_IDENTITY}"')
    assert fetch < text.index("scripts/package/build-scn.py") < text.index("--previous previous-scn.json --published-manifest published-manifest.json")
    assert 'fetch-verified.sh package-manifest published-manifest.json "${PACKAGE_SIGNER_IDENTITY}"' in text[fetch:]
