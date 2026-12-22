"""The publish job takes the package as data: it can add files, never replace what the job runs (SCN-2026-078)."""

import os
import subprocess
from pathlib import Path

import deploy_workflows
import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "trust" / "take-package.sh"


def take(tmp_path, *files, link=None):
    repo, src = tmp_path / "repo", tmp_path / "in"
    (repo / "infrastructure").mkdir(parents=True)
    (repo / "infrastructure" / "Makefile").write_text("ours")
    src.mkdir()
    for f in files:
        (src / f).parent.mkdir(parents=True, exist_ok=True)
        (src / f).write_text("theirs")
    if link:
        (src / "infrastructure").mkdir(exist_ok=True)
        os.symlink("/etc/hostname", src / link)
    r = subprocess.run(["bash", str(SCRIPT), str(src)], cwd=repo, capture_output=True, text=True)
    return r, repo


GOOD = ("infrastructure/ksi-signal.json", "infrastructure/ocr/2026-Q4/a.json", "infrastructure/ocr-resigned/2026-Q4/a.bundle",
        "build/package/decision-log.json")


def test_the_package_files_land_where_the_trust_layer_reads_them(tmp_path):
    r, repo = take(tmp_path, *GOOD)
    assert r.returncode == 0, r.stderr
    assert all((repo / f).read_text() == "theirs" for f in GOOD)


@pytest.mark.parametrize("bad", ["infrastructure/Makefile", "scripts/trust/published-set.py", "Makefile",
                                 "infrastructure/policy/extra.rego", "build/system/x.json", ".github/x.yml"])
def test_a_file_that_could_change_what_runs_stops_the_job_and_nothing_is_taken(tmp_path, bad):
    r, repo = take(tmp_path, *GOOD, bad)
    assert r.returncode == 1 and "unexpected file" in r.stderr
    assert (repo / "infrastructure" / "Makefile").read_text() == "ours"
    assert not (repo / GOOD[0]).exists()


def test_a_link_and_an_empty_package_are_refused(tmp_path):
    assert take(tmp_path / "a", link="infrastructure/x.json")[0].returncode == 1
    assert take(tmp_path / "b")[0].returncode == 1


def test_the_publish_job_downloads_the_package_apart_and_takes_it_with_this_script():
    steps = deploy_workflows.steps(deploy_workflows.TRUST)
    down = next(s for s in steps if (s.get("uses") or "").startswith("actions/download-artifact"))
    assert down["with"]["path"] == "package-in/"
    assert any("take-package.sh package-in" in (s.get("run") or "") for s in steps)
