#!/usr/bin/env python3
"""The Trust Center's inputs from the system layer, written as package output (SCN-2026-074).

Data flows one way, system -> package -> trust (layers.json). The Trust Center builder is trust-layer code, so it
reads no system register directly. This script reads them and writes two files under build/package/:

- decision-log.json: the decision register's records (data/system/decisions.json) and where they are kept;
- trust-center-inputs.json: the apps, the policy exceptions and configuration, the policy rules' annotations,
  the Checkov suppressions, the boundary classification, the gate register's check names, and the source path the
  Trust Center cites for each.

Neither file is published or signed; the Trust Center built from them is.

    build-trust-center-inputs.py [--out-dir build/package]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "system"))

import _apps  # noqa: E402
import _decisions  # noqa: E402
import _gates  # noqa: E402

DECISIONS = "data/system/decisions.json"
EXCEPTIONS = "infrastructure/policy/exceptions/data.json"
POLICY_CONFIG = "infrastructure/policy/config/data.json"
POLICY_DIR = "infrastructure/policy"
CHECKOV = ".checkov.yaml"
APPS = "data/apps.json"
CLASSIFICATION = "docs/boundary/boundary-classification.json"

# The path the Trust Center cites as the source of each figure it shows.
SOURCES = {
    "decisions": DECISIONS,
    "exceptions": EXCEPTIONS,
    "policy_config": POLICY_CONFIG,
    "checkov": CHECKOV,
    "classification": CLASSIFICATION,
    "gate_modes": "infrastructure/schemas/gate-modes.json",
    "manual_settings": "scripts/system/check-manual-settings.py",
    "runtime_divergence": "scripts/system/check-runtime-divergence.py",
}


def read_checkov_skips(path: Path) -> list[str]:
    """The check ids under skip-check in .checkov.yaml (no YAML dependency in the deploy job)."""
    skips: list[str] = []
    in_block = False
    for line in path.read_text().splitlines():
        if re.match(r"^skip-check:\s*$", line):
            in_block = True
        elif in_block and re.match(r"^\S", line):
            in_block = False
        elif in_block and (m := re.match(r"^\s*-\s*(CKV\w+)", line)):
            skips.append(m.group(1))
    return skips


def gate_checks() -> list[str]:
    """The check names the gate register knows; the Trust Center reads back only these gate events."""
    return sorted(_gates.CHECKS)


def rule_annotations(policy_dir: Path) -> list[dict[str, Any]]:
    spec = importlib.util.spec_from_file_location("check_policy_annotations",
                                                  REPO / "scripts" / "package" / "check-policy-annotations.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_rule_annotations(str(policy_dir))


def load_json(path: Path, default: Any) -> Any:
    if not path.exists() or path.stat().st_size == 0:
        return default
    return json.loads(path.read_text())


def build(root: Path = REPO) -> tuple[dict[str, Any], dict[str, Any]]:
    """(decision log, Trust Center inputs) from the registers under root."""
    apps_doc = _apps.load(root / APPS)
    register = _decisions.load(root / DECISIONS)
    decision_log = {"source": DECISIONS, "note": register.get("acceptance_note"), "decisions": register["decisions"]}
    inputs = {
        "sources": SOURCES,
        "exceptions": load_json(root / EXCEPTIONS, []),
        "policy_config": load_json(root / POLICY_CONFIG, {}),
        "rules": rule_annotations(root / POLICY_DIR),
        "checkov_skips": read_checkov_skips(root / CHECKOV),
        "apps": apps_doc["apps"],
        "shared_owner_role": apps_doc.get("shared_owner_role"),
        "classification": load_json(root / CLASSIFICATION, None),
        "gate_checks": gate_checks(),
    }
    return decision_log, inputs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--out-dir", default=str(REPO / "build" / "package"))
    a = ap.parse_args(argv)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    decision_log, inputs = build()
    (out / "decision-log.json").write_text(json.dumps(decision_log, indent=2) + "\n")
    (out / "trust-center-inputs.json").write_text(json.dumps(inputs, indent=2) + "\n")
    print(f"build-trust-center-inputs: {len(decision_log['decisions'])} decision record(s), "
          f"{len(inputs['apps'])} app(s), {len(inputs['rules'])} policy rule(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
