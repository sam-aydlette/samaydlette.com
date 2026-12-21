"""Reconciliation gives the same verdicts and the same published report before and after its split.

Phase 6 of the layer restructure (SCN-2026-070) splits the reconciliation gate into system, package and trust gates
without changing what any invariant checks. This golden is the check: the gate runs over the committed clean fixture,
the committed broken fixture and each invariant's fixture laid over the clean set, and its exit code, its violations
and the report it writes (generation time aside) must equal tests/package/golden/expected/reconcile.json.

A change that is meant to alter a verdict regenerates the golden in the same PR:

    UPDATE_GOLDENS=1 python -m pytest tests/package/test_reconcile_golden.py
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "system" / "fixtures"
CLEAN = FIXTURES / "clean"
EXPECTED = REPO / "tests" / "package" / "golden" / "expected" / "reconcile.json"
# Each invariant's committed fixture, laid over the clean set. (i) unreadable needs a refused live read, which only an
# in-process test can stage; tests/system/test_gate_modes.py covers it.
OVERLAYS = ["a", "f", "h", "i", "j", "l"]


def run_gate(work, tmp_path):
    """The three gates in order, as scripts/system/run-gates.sh runs them, with fixtures in place of live AWS.
    Returns (exit code, violations, report)."""
    commit = json.loads((CLEAN / "ksi-signal.json").read_text())["provenance"]["source"]["commit"]
    report = tmp_path / "reconcile-report.json"
    # The collected inventory the signal was built from: the signal's own components, as scripts/package/build-ksi-signal.py
    # carries them.
    collected = tmp_path / "inventory-components.json"
    collected.write_text(json.dumps({"components": json.loads((work / "ksi-signal.json").read_text())["components"]}))
    system_handoff, package_handoff = tmp_path / "reconcile-system.json", tmp_path / "reconcile-package.json"
    live = []
    if (work / "live-arns.json").exists():
        live += ["--live-fixture", str(work / "live-arns.json")]
    if (work / "live-tags.json").exists():
        live += ["--live-tags-fixture", str(work / "live-tags.json")]
    gates = [
        ("system/reconcile-system.py", ["--inventory", str(collected), *live, "--handoff", str(system_handoff)]),
        ("package/reconcile-package.py", ["--artifacts-dir", str(work), "--checkov", str(work / ".checkov.yaml"),
                                  "--decisions", str(work / "decisions.json"), "--system-handoff", str(system_handoff),
                                  "--collected", str(collected), "--handoff", str(package_handoff)]),
        ("trust/reconcile-trust.py", ["--artifacts-dir", str(work), "--dashboard", str(work / "viewer.html"),
                                "--expect-commit", commit, "--package-handoff", str(package_handoff),
                                "--report", str(report)]),
    ]
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_SHA", "GITHUB_ACTIONS", "GATE_MODES_FILE")}
    env["GATE_EVENTS_FILE"] = str(tmp_path / "events.jsonl")
    code, violations = 0, []
    for script, args in gates:
        r = subprocess.run([sys.executable, str(REPO / "scripts" / script), *args],
                           capture_output=True, text=True, env=env)
        violations += [line.strip()[2:] for line in r.stderr.splitlines() if line.strip().startswith("✗ ")]
        if r.returncode:
            code = r.returncode
            break
    doc = json.loads(report.read_text()) if report.exists() else None
    if doc:
        doc.pop("generated_at")
    return code, sorted(violations), doc


def case(tmp_path, name, base, overlay=None):
    work = tmp_path / name / "w"
    shutil.copytree(base, work)
    for src in (overlay.iterdir() if overlay else []):
        shutil.copy(src, work / src.name)
    code, violations, report = run_gate(work, tmp_path / name)
    return {"exit_code": code, "violations": violations, "report": report}


def test_the_gate_matches_its_golden(tmp_path):
    got = {"clean": case(tmp_path, "clean", CLEAN), "broken": case(tmp_path, "broken", FIXTURES / "broken")}
    for o in OVERLAYS:
        got[o] = case(tmp_path, o, CLEAN, FIXTURES / "reconcile" / o)
    text = json.dumps(got, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if os.environ.get("UPDATE_GOLDENS"):
        EXPECTED.write_text(text)
    assert EXPECTED.read_text() == text
    # The golden is meaningful: the clean set passes with a report, and every other case fails without one.
    assert got["clean"]["exit_code"] == 0 and got["clean"]["report"]
    for name in ["broken", *OVERLAYS]:
        assert got[name]["exit_code"] == 1 and got[name]["violations"] and got[name]["report"] is None, name
