"""The deploy's workflows, read as the one sequence they run in (SCN-2026-078).

deploy.yml calls the checks (deploy-with-opa.yml), then one workflow per layer. Tests that hold the deploy to an order or
a content read it here, so a step may move between files without a test silently reading the wrong one.

The nightly runs its own jobs, then the `refresh` job of package-build.yml and of trust-publish.yml. A deploy skips those
two jobs, so the deploy's readers leave them out and the nightly's readers add them.
"""

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
CHECKS = WORKFLOWS / "deploy-with-opa.yml"
DEPLOY = WORKFLOWS / "deploy.yml"
SYSTEM = WORKFLOWS / "system-deploy.yml"
PACKAGE = WORKFLOWS / "package-build.yml"
TRUST = WORKFLOWS / "trust-publish.yml"
LAYERS = (SYSTEM, PACKAGE, TRUST)
NIGHTLY = WORKFLOWS / "evidence-nightly.yml"
REFRESH = "\n  refresh:\n"


def text():
    """Every file of the deploy, in the order they run."""
    return "\n".join(p.read_text().split(REFRESH)[0] for p in (CHECKS, *LAYERS))


def nightly_text():
    """The nightly's file, then the two refresh jobs it calls."""
    refresh = [p.read_text().split(REFRESH) for p in (PACKAGE, TRUST)]
    assert all(len(r) == 2 for r in refresh), "one refresh job each, last in its file"
    return NIGHTLY.read_text() + "".join(REFRESH + r[1] for r in refresh)


def steps(*files):
    """The steps of the layer workflows (or of `files`), in the order they run."""
    return [s for p in files or LAYERS for name, job in jobs(p).items() if name != "refresh"
            for s in job.get("steps", [])]


def refresh_steps(path):
    return jobs(path)["refresh"]["steps"]


def jobs(path):
    return yaml.safe_load(path.read_text())["jobs"]
