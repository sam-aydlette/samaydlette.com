"""CDS-CSO-IRP: the policy index (scripts/package/build-policy-index.py) lists every policy and procedure, with all
seven fields the rule names."""

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_policy_index", REPO / "scripts" / "package" / "build-policy-index.py")
index = importlib.util.module_from_spec(spec)
spec.loader.exec_module(index)


@pytest.fixture
def dated(monkeypatch):
    """Dates come from git history, which a shallow test checkout lacks; test_published_claims.py covers them."""
    monkeypatch.setattr(index, "_last_change", lambda path: ("2026-01-02", "a" * 40))
    monkeypatch.setattr(index, "_is_shallow", lambda: False)


@pytest.fixture
def repo(tmp_path, monkeypatch, dated):
    (tmp_path / "docs" / "policies").mkdir(parents=True)
    (tmp_path / "docs" / "policies" / "ac-policy.md").write_text("# AC\n\nWho may do | what.\n")
    monkeypatch.setattr(index, "REPO", tmp_path)
    return tmp_path


def run(monkeypatch, out):
    monkeypatch.setattr("sys.argv", ["x", "--output", str(out / "i.json"), "--md-output", str(out / "i.md")])
    return index.main()


def test_every_policy_and_procedure_in_the_repository_is_indexed(dated, monkeypatch, tmp_path):
    assert run(monkeypatch, tmp_path) == 0
    entries = json.loads((tmp_path / "i.json").read_text())["entries"]
    got = {e["file"] for e in entries}
    # Named here, apart from the generator's own lists, so that narrowing them fails.
    expected = {str(p.relative_to(REPO)) for d in ("policies", "runbooks") for p in (REPO / "docs" / d).glob("*.md")}
    expected -= {"docs/policies/README.md"}
    expected |= {f"docs/{n}.md" for n in ("continuous-monitoring-plan", "incident-response", "privacy-threshold-analysis",
                                         "recovery-plan", "rules-of-behavior", "security-review", "supply-chain")}
    expected |= {"docs/scn/README.md", "docs/silk-reeling-deploy.md", "infrastructure/bootstrap/README.md"}
    assert expected <= got
    assert all(set(index.FIELDS) == set(e) for e in entries)


def test_every_document_left_out_exists_and_says_why():
    for pattern, why in index.NOT_POLICIES.items():
        assert list(REPO.glob(pattern)) and len(why) > 10, pattern


def test_a_new_family_policy_is_indexed(repo):
    (repo / "docs" / "policies" / "zz-policy.md").write_text("# ZZ\n\nNew.\n")
    assert "docs/policies/zz-policy.md" in index.files_to_index(repo)


@pytest.mark.parametrize("where", ["docs/new-procedure.md", "docs/runbooks/new.md", "docs/policies/new-standard.md"])
def test_a_new_document_nobody_classified_fails_the_build(repo, monkeypatch, where):
    (repo / where).parent.mkdir(exist_ok=True)
    (repo / where).write_text("# New\n\nDo this.\n")
    with pytest.raises(SystemExit, match=f"{where}: missing related_practices"):
        run(monkeypatch, repo)
    assert not (repo / "i.json").exists()


@pytest.mark.parametrize("field", ["name", "file", "summary", "word_count", "version", "last_updated",
                                   "related_practices"])
@pytest.mark.parametrize("bad", [None, "", "  ", 0])
def test_a_missing_or_blank_field_fails_the_build(field, bad):
    entry = {"name": "AC", "file": "docs/x.md", "summary": "s", "word_count": 3, "version": "git:1",
             "last_updated": "2026-01-02", "related_practices": "AC family"}
    index.check_entries([entry])
    entry[field] = bad
    with pytest.raises(SystemExit, match=field):
        index.check_entries([entry])
    del entry[field]
    with pytest.raises(SystemExit, match=field):
        index.check_entries([entry])


@pytest.mark.parametrize("text, field", [("# \n\nWords.\n", "name"), ("# Title only\n", "summary"), ("", "word_count")])
def test_a_document_that_yields_a_blank_field_fails_the_build(repo, monkeypatch, text, field):
    (repo / "docs" / "policies" / "ac-policy.md").write_text(text)
    with pytest.raises(SystemExit, match=field):
        run(monkeypatch, repo)


def test_an_empty_index_fails():
    with pytest.raises(SystemExit, match="no policies"):
        index.check_entries([])


def test_the_human_readable_index_has_the_same_seven_fields(repo, monkeypatch):
    run(monkeypatch, repo)
    [row] = [ln for ln in (repo / "i.md").read_text().splitlines() if "ac-policy" in ln]
    assert row == ("| AC | `docs/policies/ac-policy.md` | Who may do \\| what. | 7 | `git:aaaaaaaaaaaa` | 2026-01-02 "
                   "| AC family |")
