"""What one deploy job hands the next as a workflow artifact, which anyone signed in to GitHub can download
(SCN-2026-078): a fixed list, the account ID masked, every file screened, and nothing handed on when the screen fails."""

import importlib.util
import json
import re
import stat
import sys
from pathlib import Path

import deploy_workflows
import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import _screen  # noqa: E402

_spec = importlib.util.spec_from_file_location("pack_handoff", REPO / "scripts" / "system" / "pack-handoff.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

ACCOUNT = "1234" + "56789012"
CONFIG = REPO / "scripts" / "lib" / "gitleaks.toml"


@pytest.fixture
def gitleaks(tmp_path, monkeypatch):
    """A gitleaks that flags any file holding the word LEAK, in the real report format."""
    exe = tmp_path / "gitleaks"
    exe.write_text(f"#!{sys.executable}\n" + '''import json, pathlib, sys
a = sys.argv
hits = [{"File": str(p), "RuleID": "test-rule", "StartLine": 1} for p in sorted(pathlib.Path(a[2]).iterdir())
        if b"LEAK" in p.read_bytes()]
pathlib.Path(a[a.index("--report-path") + 1]).write_text(json.dumps(hits))
''')
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("GITLEAKS", str(exe))


def tree(tmp_path, **files):
    root = tmp_path / "root"
    for name, body in files.items():
        p = root / name.replace("__", ".")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


def test_the_account_id_is_masked_in_the_copy_and_kept_in_the_original(tmp_path, gitleaks):
    root = tree(tmp_path, a__json=json.dumps({"arn": f"arn:aws:iam::{ACCOUNT}:role/x"}))
    assert _screen.pack(root, tmp_path / "out", ("a.json",), CONFIG, redact=("a.json",)) == 1
    assert ACCOUNT not in (tmp_path / "out" / "a.json").read_text()
    assert ACCOUNT in (root / "a.json").read_text()


@pytest.mark.parametrize("body", [f'{{"arn": "arn:aws:iam::{ACCOUNT}:role/x"}}', '{"k": "LEAK"}'])
def test_a_file_that_fails_the_screen_is_not_handed_on(tmp_path, gitleaks, body):
    root = tree(tmp_path, a__json="{}", b__json=body)
    with pytest.raises(SystemExit, match="b.json") as e:
        _screen.pack(root, tmp_path / "out", ("a.json", "b.json"), CONFIG)
    assert ACCOUNT not in str(e.value)
    assert not (tmp_path / "out").exists()


def test_a_screen_that_cannot_run_hands_on_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS", str(tmp_path / "absent"))
    with pytest.raises(SystemExit, match="did not run"):
        _screen.pack(tree(tmp_path, a__json="{}"), tmp_path / "out", ("a.json",), CONFIG)
    assert not (tmp_path / "out").exists()


def test_a_missing_file_fails_unless_it_is_optional(tmp_path, gitleaks):
    root = tree(tmp_path, a__json="{}")
    with pytest.raises(SystemExit, match="b.json"):
        _screen.pack(root, tmp_path / "out", ("a.json", "b.json"), CONFIG)
    assert _screen.pack(root, tmp_path / "out", ("a.json", "b.json"), CONFIG, optional=("b.json",)) == 1


def test_an_output_directory_that_holds_files_is_refused(tmp_path, gitleaks):
    root = tree(tmp_path, a__json="{}")
    with pytest.raises(SystemExit, match="already holds files"):
        _screen.pack(root, root, ("a.json",), CONFIG)


def test_the_hand_off_names_no_state_plan_or_raw_response():
    assert not [f for f in mod.FILES if re.search(r"tfstate|tfplan|outputs|dependabot", f)]


def test_the_only_artifacts_a_deploy_uploads_are_screened_or_named_here():
    """A new upload is a new public file: it goes through a pack script, or is added here on purpose."""
    uploads = {}
    for wf in deploy_workflows.LAYERS:
        for s in deploy_workflows.steps(wf):
            if (s.get("uses") or "").startswith("actions/upload-artifact"):
                uploads[s["with"]["name"]] = s["with"]["path"]
    nightly = {s["with"]["name"] for job in deploy_workflows.jobs(deploy_workflows.NIGHTLY).values()
               for s in job.get("steps", []) if (s.get("uses") or "").startswith("actions/upload-artifact")}
    assert nightly == {"nightly-sast-results", "pinned-inventory", "system-handoff", "gate-results-nightly"}
    packed = {"system-handoff", "package"}
    assert packed <= set(uploads)
    # The policy decisions and each job's gate results, which carry check ids and counts.
    assert set(uploads) - packed == {"compliance-report", "gate-results-system", "gate-results-package",
                                     "gate-results-trust"}, uploads


def test_no_workflow_uploads_a_plan_or_a_state_file():
    """A saved plan embeds the whole Terraform state. The screen passes by file, so the plan must never be a file."""
    for wf in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        for name, job in yaml.safe_load(wf.read_text())["jobs"].items():
            for s in job.get("steps", []):
                if (s.get("uses") or "").startswith("actions/upload-artifact"):
                    paths = s["with"]["path"]
                    assert not re.search(r"tfplan|tfstate|\.tfvars|terraform-plan", s["with"]["name"] + paths), (wf.name, name)
                    assert not re.search(r"(^|\n)\s*(\.|infrastructure|build)/?\*{0,2}\s*(\n|$)", paths), (
                        wf.name, name, "a whole directory could hold a plan")
    assert mod.PLAN_FILES == ("infrastructure/validations.json", "infrastructure/trust-root-plan.json")


def test_the_checks_job_screens_what_it_hands_the_system_job():
    steps = deploy_workflows.jobs(deploy_workflows.CHECKS)["compliance-check"]["steps"]
    pack = next(i for i, s in enumerate(steps) if "pack-handoff.py --plan plan-results" in (s.get("run") or ""))
    up = next(i for i, s in enumerate(steps) if (s.get("with") or {}).get("name") == "plan-results")
    assert pack < up and steps[up]["with"]["path"] == "plan-results/"


NIGHTLY_TREE = {"infrastructure/ksi-signal__json": "{}", "infrastructure/ksi-signal__bundle": "sig"}


def test_the_nightly_hands_on_what_its_checks_reached_masked(tmp_path, gitleaks, monkeypatch):
    raw = json.dumps({"arn": f"arn:aws:iam::{ACCOUNT}:role/x"})
    root = tree(tmp_path, **NIGHTLY_TREE, **{"build/system/findings__json": raw, "infrastructure/tfplan__json": raw})
    monkeypatch.setattr(mod, "REPO", root)
    assert mod.main(["--nightly", str(tmp_path / "out")]) == 0
    got = {str(p.relative_to(tmp_path / "out")) for p in (tmp_path / "out").rglob("*") if p.is_file()}
    assert got == {"infrastructure/ksi-signal.json", "infrastructure/ksi-signal.bundle", "build/system/findings.json"}
    assert ACCOUNT not in (tmp_path / "out" / "build" / "system" / "findings.json").read_text()


def test_the_nightly_hands_on_nothing_without_the_signed_inventory(tmp_path, gitleaks, monkeypatch):
    monkeypatch.setattr(mod, "REPO", tree(tmp_path, **{"infrastructure/ksi-signal__json": "{}"}))
    with pytest.raises(SystemExit, match="ksi-signal.bundle"):
        mod.main(["--nightly", str(tmp_path / "out")])


def test_what_the_nightly_masks_and_leaves_unscreened_matches_the_deploy():
    assert set(mod.PUBLIC) <= set(mod.NIGHTLY_COLLECTED)
    for f in ("build/system/findings.json", "build/system/reconcile-system.json", "infrastructure/detection.json"):
        assert f in mod.REDACT and f in mod.NIGHTLY_COLLECTED


@pytest.mark.parametrize("args", [[], ["--plan"], ["--nightly"], ["--other"], ["a", "b"]])
def test_the_usage_is_checked(args):
    assert mod.main(args) == 2
