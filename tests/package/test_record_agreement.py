"""records.agree (scripts/package/check-record-agreement.py): a fact stated in two places agrees."""

import csv
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "package" / "fixtures" / "record-agreement" / "dec-001-drift"
spec = importlib.util.spec_from_file_location("check_record_agreement", REPO / "scripts" / "package" / "check-record-agreement.py")
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)


def tree(tmp_path, prose="", status="Closed 2099-01-03, verified: fixture.", readme_status=None, record_status=None,
         closed_on="2026-06-15", decision_text=""):
    root = tmp_path / "t"
    shutil.copytree(FIX, root)
    dec = json.loads((root / "data" / "system" / "decisions.json").read_text())
    dec["decisions"][0].update(closed_on=closed_on, justification="j " + decision_text)
    (root / "data" / "system" / "decisions.json").write_text(json.dumps(dec))
    reg = root / "docs" / "scn" / "scn-register.csv"
    rows = list(csv.DictReader(reg.open()))
    rows[0]["status"] = status
    w = csv.DictWriter(reg.open("w", newline=""), fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    short = ra.status_of(status)
    shown = "Closed " + short.split()[1] + ", verified" if short.startswith("closed") else "Open"
    (root / "docs" / "scn" / "README.md").write_text(
        f"| SCN | Type | Change | Status |\n|---|---|---|---|\n"
        f"| [SCN-2099-001](SCN-2099-001-fixture.md) | Adaptive | fixture | {readme_status or shown} |\n")
    (root / "docs" / "scn" / "SCN-2099-001-fixture.md").write_text(
        f"# SCN-2099-001\n\n| | |\n| --- | --- |\n| **Status** | **{record_status or shown}.** |\n")
    (root / "README.md").write_text(prose)
    return root


def run(root):
    stats, problems = ra.run(root)
    return stats, problems


def test_the_dec_001_drift_fails(tmp_path):
    """The known-bad fixture: prose says closed 2026-06-15, the record 2026-05-08."""
    _, problems = run(FIX)
    assert len(problems) == 1 and "POAM-001 closed 2026-06-15" in problems[0] and "2026-05-08" in problems[0]


def test_agreeing_prose_passes_and_counts(tmp_path):
    stats, problems = run(tree(tmp_path, "Moved to OIDC ([POAM-001](data/system/decisions.json), closed 2026-06-15).\n"))
    assert problems == [] and stats["checked"] >= 1


def test_link_targets_tags_and_emphasis_do_not_hide_a_claim(tmp_path):
    root = tree(tmp_path, "<p><strong>DEC-001</strong> (`closed` on 2026-06-14)</p>\n")
    _, problems = run(root)
    assert problems and "DEC-001 closed 2026-06-14" in problems[0]


def test_an_ambiguous_sentence_is_skipped_not_guessed(tmp_path):
    stats, problems = run(tree(tmp_path, "DEC-001 and SCN-2099-001 closed 2026-01-01.\n"
                                         "DEC-001 was reviewed 2026-02-02 and closed 2026-01-01.\n"))
    assert problems == [] and stats["skipped: another ID or date in between"] == 2


def test_an_scn_closure_is_its_verified_date_not_date_finished(tmp_path):
    """SCN-2099-001 finished 2099-01-02 and was verified closed 2099-01-03; both are true."""
    assert run(tree(tmp_path / "a", "SCN-2099-001 (closed 2099-01-03).\n"))[1] == []
    _, problems = run(tree(tmp_path / "c", "SCN-2099-001 (closed 2099-01-02).\n"))
    assert problems and "closure in its status is 2099-01-03" in problems[0]
    assert run(tree(tmp_path / "b", "SCN-2099-001 was initiated 2099-01-01.\n"))[1] == []


def test_undated_status_words_are_not_judged(tmp_path):
    assert run(tree(tmp_path, "DEC-001 remains open until the migration is complete.\n"))[1] == []


def test_an_scn_status_must_match_across_register_record_and_readme(tmp_path):
    _, problems = run(tree(tmp_path, readme_status="Open"))
    assert problems and "SCN-2099-001: status differs" in problems[0] and "README open" in problems[0]
    _, problems = run(tree(tmp_path / "b", record_status="Closed 2099-01-04, verified"))
    assert problems and "record closed 2099-01-04" in problems[0]


def test_a_record_closed_before_a_pull_request_it_cites_fails(tmp_path):
    """Merge dates come from git; a throwaway repository stands in for the history."""
    root = tree(tmp_path, closed_on="2026-06-15", decision_text="Remediated in #70.")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_COMMITTER_DATE": "2026-06-16T12:00:00Z",
           "GIT_AUTHOR_DATE": "2026-06-16T12:00:00Z", "PATH": "/usr/bin:/bin"}

    def git(*a):
        subprocess.run(["git", *a], cwd=root, env=env, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "Fix the deployer (#70)")
    stats, problems = run(root)
    assert problems == ["DEC-001: closed 2026-06-15, but it cites #70, which merged 2026-06-16"]
    assert stats["cited pull requests compared"] == 1


def test_a_shallow_or_missing_history_is_reported_as_skipped(tmp_path):
    stats, _ = run(tree(tmp_path))
    assert stats["skipped: git history is shallow, so merge dates are unknown"] == 1


def test_the_repository_agrees_with_itself():
    stats, problems = run(REPO)
    assert problems == [], problems
    assert stats["checked"] > 0 and stats["SCN records compared"] > 0
