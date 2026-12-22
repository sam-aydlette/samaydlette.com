"""The KSI signal built end to end from frozen inputs matches its committed golden.

Phase 4 of the layer restructure (SCN-2026-070) splits the inventory collection (system layer) from the signal's
derivation (package layer) without changing what is published. This golden is the check: the pipeline runs over a
frozen Terraform state, bootstrap state, lockfile, SBOM, website, validations, KSI catalog, app manifest, third-party
register and policy annotations, with a fixed clock, signal ID and CI identity, and the signal must equal
tests/package/golden/expected/ksi-signal.json byte for byte.

A change that is meant to alter the signal regenerates the golden in the same PR:

    UPDATE_GOLDENS=1 python -m pytest tests/package/test_ksi_signal_golden.py
"""

import importlib.util
import json
import os
import shutil
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "package" / "golden"
INPUTS = GOLDEN / "inputs" / "ksi-pipeline"
EXPECTED = GOLDEN / "expected" / "ksi-signal.json"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))

import _apps  # noqa: E402
import _ksi_methods  # noqa: E402
import _redact  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_golden", next((REPO / "scripts").glob(f"*/{name}.py")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz else NOW.replace(tzinfo=None)


def _inputs(name):
    return json.loads((INPUTS / name).read_text())


def _tree(tmp_path):
    """The working tree the deploy runs the builder in, from the frozen inputs."""
    (tmp_path / "data").mkdir()
    shutil.copy(GOLDEN / "inputs" / "system-profile.json", tmp_path / "data" / "system-profile.json")
    shutil.copytree(INPUTS / "website", tmp_path / "website")
    infra = tmp_path / "infrastructure"
    (infra / "schemas").mkdir(parents=True)
    (infra / "lambda").mkdir()
    shutil.copy(INPUTS / "ksi-catalog.json", infra / "schemas" / "ksi-catalog.json")
    shutil.copy(INPUTS / "lambda-package-lock.json", infra / "lambda" / "package-lock.json")
    shutil.copy(INPUTS / "validations.json", infra / "validations.json")
    shutil.copy(INPUTS / "sbom-python.json", infra / "sbom-python.json")
    return infra


def _pin(monkeypatch, mod, signal):
    """Every input the builder would read from the live repo, AWS or the clock, pinned."""
    state, outputs = _inputs("tf-state.json"), _inputs("tf-outputs.json")
    real_load, real_external = _apps.load, mod.build_external_components
    monkeypatch.setattr(mod, "run_terraform", lambda args: state if args[0] == "show" else outputs)
    monkeypatch.setattr(mod, "build_live_log_groups", lambda _existing, region="us-east-2": [])
    monkeypatch.setattr(mod, "build_external_components",
                        lambda third_party_path=None: real_external(INPUTS / "third-party-components.json"))
    monkeypatch.setattr(_apps, "load", lambda path=None: real_load(INPUTS / "apps.json"))
    monkeypatch.setattr(_ksi_methods, "rule_annotations", lambda policy_dir=None: _inputs("rule-annotations.json"))
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID("12345678-1234-4123-8123-123456789abc"))
    monkeypatch.setattr(signal, "datetime", FixedClock)


def run_pipeline(tmp_path, monkeypatch):
    infra = _tree(tmp_path)
    monkeypatch.setenv("BOOTSTRAP_STATE_JSON", str(INPUTS / "bootstrap-state.json"))
    for k, v in {"GITHUB_REPOSITORY": "example/site", "GITHUB_SHA": "0" * 40, "GITHUB_RUN_ID": "1",
                 "GITHUB_REF": "refs/heads/main", "KSI_SIGN": "1",
                 "GITHUB_WORKFLOW_REF": "example/site/.github/workflows/deploy-with-opa.yml@refs/heads/main"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.chdir(infra)
    collect, signal = load("collect-inventory"), load("build-ksi-signal")
    _pin(monkeypatch, collect, signal)
    inventory = tmp_path / "build" / "system" / "inventory-components.json"
    collect.main(["--output", str(inventory)])
    signal.main(["--inventory", str(inventory)])
    return (infra / "ksi-signal.json").read_text()


def canonical(text):
    """The signal with each KSI's evidence.component_refs sorted. The builder lists them by iterating a set, so
    their order follows Python's hash seed and differs between runs; the order carries no meaning."""
    doc = json.loads(text)
    for k in doc["ksis"]:
        k["evidence"]["component_refs"] = sorted(k["evidence"]["component_refs"])
    return json.dumps(doc, indent=2) + "\n"


def test_the_ksi_signal_matches_its_golden(tmp_path, monkeypatch):
    got = canonical(run_pipeline(tmp_path, monkeypatch))
    if os.environ.get("UPDATE_GOLDENS") == "1":
        EXPECTED.write_text(got)
    assert got == EXPECTED.read_text(), "the KSI signal changed; see the module docstring to regenerate on purpose"


def test_the_golden_exercises_every_source():
    doc = json.loads(EXPECTED.read_text())
    types = {c["type"] for c in doc["components"]}
    assert {"object_store", "cdn_distribution", "function", "iam_role", "oidc_provider", "kms_key",
            "npm_package", "pypi_package", "html_artifact", "external_service"} <= types
    assert doc["validations"] and doc["ksis"] and doc["provenance"]["attestation"]


def test_the_signal_is_the_same_from_the_masked_inventory_the_system_hands_over(tmp_path, monkeypatch):
    """The hand-off masks the account ID before the package layer sees the inventory (SCN-2026-078)."""
    plain = canonical(run_pipeline(tmp_path, monkeypatch))
    inventory = tmp_path / "build" / "system" / "inventory-components.json"
    named = inventory.read_text().replace("ACCOUNT", "1234" + "56789012")
    assert named != inventory.read_text(), "the frozen inputs name an account"
    inventory.write_text(json.dumps(_redact.redact(json.loads(named))))
    signal = load("build-ksi-signal")
    monkeypatch.setattr(signal, "datetime", FixedClock)
    signal.main(["--inventory", str(inventory)])
    assert canonical((tmp_path / "infrastructure" / "ksi-signal.json").read_text()) == plain
