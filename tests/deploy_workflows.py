"""The deploy's workflows, read as the one sequence they run in (SCN-2026-078).

deploy.yml calls the checks (deploy-with-opa.yml), then one workflow per layer. Tests that hold the deploy to an order or
a content read it here, so a step may move between files without a test silently reading the wrong one.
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


def text():
    """Every file of the deploy, in the order they run."""
    return "\n".join(p.read_text() for p in (CHECKS, *LAYERS))


def steps(*files):
    """The steps of the layer workflows (or of `files`), in the order they run."""
    return [s for p in files or LAYERS for job in yaml.safe_load(p.read_text())["jobs"].values() for s in job.get("steps", [])]


def jobs(path):
    return yaml.safe_load(path.read_text())["jobs"]
