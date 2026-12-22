"""The significant change evaluation log (scripts/package/build-scn-evaluations.py):
SCN-CSO-MAR (auditable records of every evaluation) and SCN-CSO-HRM (JSON and
human-readable)."""

import csv
import importlib.util
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_scn_evaluations", REPO / "scripts" / "package" / "build-scn-evaluations.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def _git(root, *args, date="2026-12-01T00:00:00Z"):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    return subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, text=True, check=True).stdout.strip()


def _commit(root, files, date):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "change", date=date)
    return _git(root, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path, monkeypatch):
    """A main branch with: a change before the analysis existed, the change that
    adds the questions file, an article edit and an infrastructure change."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, {"README.md": "x\n"}, "2026-05-01T00:00:00Z")
    old = _commit(root, {"website/pages/a.html": "<p>one</p>\n"}, "2026-06-10T00:00:00Z")
    rules = _commit(root, {"data/sia-questions.json": (REPO / "data" / "sia-questions.json").read_text()},
                    "2026-11-10T00:00:00Z")
    article = _commit(root, {"website/pages/a.html": "<p>two</p>\n"}, "2026-11-20T00:00:00Z")
    infra = _commit(root, {"infrastructure/bootstrap/iam.tf": "# role\n"}, "2026-12-01T00:00:00Z")
    monkeypatch.setattr(ev, "REPO", root)
    return {"root": root, "old": old, "rules": rules, "article": article, "infra": infra}


def pr(number, sha, body="", merged="2026-12-01T00:00:00Z", title="a change", author="sam"):
    return {"number": number, "title": title, "body": body, "merged_at": merged, "merge_commit_sha": sha,
            "author": author}


def prs(h, infra_body="SCN-Type: adaptive\n\nSIA:\n- access: yes\n"):
    return [pr(1, h["old"], "SCN-Type: routine-recurring", "2026-06-10T00:00:00Z"),
            pr(2, h["rules"], "SCN-Type: adaptive", "2026-11-10T00:00:00Z"),
            pr(3, h["article"], "", "2026-11-20T00:00:00Z"),
            pr(4, h["infra"], infra_body, "2026-12-01T00:00:00Z")]


def build(h, items, since="2026-06-03"):
    return ev.build(items, since, "HEAD", "sig-1", NOW, "abc123")


def by_pr(doc):
    return {x["pr"]: x for x in doc["evaluations"]}


def test_every_merged_change_is_evaluated_with_the_rules_in_force_when_it_merged(history):
    """SCN-CSO-MAR: changes before the analysis existed record their declaration;
    later ones are evaluated again with the questions file at their base."""
    doc = build(history, prs(history))
    e = by_pr(doc)
    assert [x["pr"] for x in doc["evaluations"]] == [4, 3, 2, 1]
    assert e[1]["method"] == e[2]["method"] == "declaration" and e[1]["derived"] is None
    assert e[1]["declared"] == "routine-recurring" and e[1]["agrees"] is None
    assert e[3]["method"] == "analysis" and e[3]["derived"] == "not-significant" and e[3]["agrees"] is True
    assert e[3]["rules_at"] == history["rules"]
    assert e[4]["derived"] == "adaptive" and e[4]["agrees"] is True
    assert {"id": "access", "answer": "yes", "reason": ""} in e[4]["answers"]
    assert doc["summary"] == {"evaluations": 4, "by_method": {"analysis": 2, "declaration": 2},
                              "by_type": {"adaptive": 2, "not-significant": 1, "routine-recurring": 1},
                              "disagreements": 0}


def test_a_disagreement_is_recorded_not_hidden(history):
    """A change declared routine-recurring that the analysis finds adaptive."""
    doc = build(history, prs(history, infra_body="SCN-Type: routine-recurring\n\nSIA:\n- access: yes\n"))
    e = by_pr(doc)[4]
    assert e["declared"] == "routine-recurring" and e["derived"] == "adaptive" and e["agrees"] is False
    assert any("analysis gives `adaptive`" in x for x in e["errors"])
    assert doc["summary"]["disagreements"] == 1


def test_an_unreadable_sia_block_is_recorded_as_an_error(history):
    doc = build(history, prs(history, infra_body="SCN-Type: adaptive\n\nSIA:\n- access: yes\n- access: no (x)\n"))
    e = by_pr(doc)[4]
    assert e["agrees"] is False and e["derived"] is None and "answered twice" in e["errors"][0]


def test_only_changes_since_the_first_scn_are_logged(history):
    assert [x["pr"] for x in build(history, prs(history), since="2026-11-15")["evaluations"]] == [4, 3]


def test_a_merge_missing_from_history_fails_and_a_later_one_is_left_out(history):
    missing = pr(5, "f" * 40, merged="2026-11-30T00:00:00Z")
    with pytest.raises(SystemExit, match="#5 merged before this commit"):
        build(history, prs(history) + [missing])
    later = pr(6, "e" * 40, merged="2026-12-02T00:00:00Z")
    assert 6 not in by_pr(build(history, prs(history) + [later]))


def test_published_text_is_masked(history):
    body = ("SCN-Type: adaptive\nSCN-Rationale: talks to 10.0.0.1/24 as ops@example.com\n\nSIA:\n"
            "- access: yes (account 123456789012 on 127.0.0.1)\n")
    e = by_pr(build(history, prs(history, infra_body=body)))[4]
    text = json.dumps(e)
    assert "10.0.0.1" not in text and "127.0.0.1" not in text and "example.com" not in text
    assert "123456789012" not in text and "[address]" in e["rationale"] and "[email]" in e["rationale"]
    assert e["description_sha256"] == ev.hashlib.sha256(body.encode()).hexdigest()


def test_a_malformed_input_line_fails(tmp_path):
    bad = tmp_path / "prs.jsonl"
    bad.write_text('{"number": 1, "merged_at": "2026-12-01T00:00:00Z", "merge_commit_sha": "nope"}\n')
    with pytest.raises(SystemExit, match="merge_commit_sha"):
        ev.read_prs(bad)
    bad.write_text(json.dumps(pr(1, "a" * 40)) + "\n" + json.dumps(pr(1, "b" * 40)) + "\n")
    with pytest.raises(SystemExit, match="twice"):
        ev.read_prs(bad)


def test_json_and_markdown_carry_every_evaluation(history):
    """SCN-CSO-HRM: machine-readable and human-readable."""
    doc = build(history, prs(history, infra_body="SCN-Type: routine-recurring\n\nSIA:\n- access: yes\n"))
    assert doc["fedramp_id"] == ev.fedramp_id(ev.SYSTEM_PROFILE) and doc["signal_id"] == "sig-1" and doc["availability"]
    md = ev.render_markdown(doc)
    for n in (1, 2, 3, 4):
        assert f"| #{n} |" in md
    assert "| routine-recurring | adaptive | **no** |" in md and "disagree:** 1" in md


def test_the_log_starts_at_the_first_scn_in_the_register():
    with ev.REGISTER.open(newline="", encoding="utf-8") as f:
        dates = [r["date_initiated"] for r in csv.DictReader(f) if r["date_initiated"]]
    assert ev.first_scn_date() == min(dates)
