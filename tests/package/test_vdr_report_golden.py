"""The VDR built end to end from frozen inputs matches its committed golden.

Phase 5 of the layer restructure (SCN-2026-070) splits finding collection (system layer) from the VDR's evaluation and
report (package layer) without changing what is published. This golden is the check: the pipeline runs over frozen
OPA, Checkov, Dependabot, Grype, AWS, ZAP, KEV and EPSS inputs, a frozen inventory, previous report and registers,
with a fixed clock and report ID, and the report and its Markdown rendering must equal
tests/package/golden/expected/vdr-report.json and vdr-report.md byte for byte.

A change that is meant to alter the report regenerates the golden in the same PR:

    UPDATE_GOLDENS=1 python -m pytest tests/package/test_vdr_report_golden.py
"""

import importlib.util
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "package" / "golden"
INPUTS = GOLDEN / "inputs" / "vdr-pipeline"
EXPECTED = GOLDEN / "expected"
NOW = datetime(2026, 11, 5, 12, 0, tzinfo=timezone.utc)
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
sys.path.insert(0, str(REPO / "scripts" / "lib"))

import _gates  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_golden", next((REPO / "scripts").glob(f"*/{name}.py")))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz else NOW.replace(tzinfo=None)


def _build(tmp_path, monkeypatch):
    """Run the VDR pipeline the way the deploy does (collect, then build) over the frozen inputs; returns (exit code, json, md)."""
    collector, vdr = load("collect-findings"), load("build-vdr-report")
    allowlist = collector.load_zap_allowlist(INPUTS / "zap-allowlist.json")
    monkeypatch.setattr(collector, "load_zap_allowlist", lambda *a, **k: allowlist)
    for mod in (collector, vdr, _gates):
        monkeypatch.setattr(mod, "datetime", FixedClock)
    report_id = vdr.new_report_id(lambda: uuid.UUID("12345678-1234-4123-8123-123456789abc"))
    monkeypatch.setattr(vdr, "new_report_id", lambda *a, **k: report_id)
    monkeypatch.delenv(_gates.EVENTS_ENV, raising=False)
    monkeypatch.delenv("GATE_MODES_FILE", raising=False)
    collected, out, md = tmp_path / "findings.json", tmp_path / "vdr-report.json", tmp_path / "vdr-report.md"
    i = {n: str(INPUTS / n) for n in os.listdir(INPUTS)}
    rc = collector.main([
        "--opa", i["validations.json"], "--checkov", i["checkov.sarif"], "--dependabot", i["dependabot.json"],
        "--grype", i["grype.json"], "--findings", i["aws-findings.json"], "--zap", i["zap-report.json"],
        "--output", str(collected)])
    assert rc == 0
    monkeypatch.setattr(sys, "argv", [
        "build-vdr-report.py", "--collected", str(collected),
        "--kev", i["kev.json"], "--epss", i["epss.csv"],
        "--checkov-yaml", i["checkov.yaml"], "--previous-vdr", i["previous-vdr.json"],
        "--ksi-signal", i["ksi-signal.json"], "--decisions", i["decisions.json"],
        "--mitigations", i["mitigations.json"], "--check-records", i["check-records.json"],
        "--lev-overrides", i["lev-overrides.json"], "--check-vectors", i["check-vectors.json"],
        "--pain-config", i["vdr-pain-config.json"],
        "--output", str(out), "--md-output", str(md)])
    rc = vdr.main()
    return rc, out.read_text(), md.read_text()


def _relative(text):
    """Input paths as the golden records them: relative to the inputs directory."""
    return text.replace(str(INPUTS) + "/", "")


def test_the_vdr_matches_its_golden(tmp_path, monkeypatch):
    rc, report, md = _build(tmp_path, monkeypatch)
    got = {"vdr-report.json": _relative(report), "vdr-report.md": _relative(md)}
    got["vdr-report.json"] = json.dumps({"exit_code": rc, "report": json.loads(got["vdr-report.json"])},
                                        indent=2, sort_keys=True) + "\n"
    for name, text in got.items():
        path = EXPECTED / name
        if os.environ.get("UPDATE_GOLDENS"):
            path.write_text(text)
        assert path.exists(), f"no golden for {name}; run with UPDATE_GOLDENS=1 to create it"
        assert text == path.read_text(), f"{name} differs from its golden; if intended, regenerate it with UPDATE_GOLDENS=1"


def test_the_golden_has_findings_from_every_input():
    """The golden exercises each collector input, so a split that drops one fails it."""
    report = json.loads((EXPECTED / "vdr-report.json").read_text())["report"]
    sources = {f.get("source") for f in report["findings"] + report.get("false_positives", [])
               + report.get("risk_accepted", [])}
    assert {"opa", "grype", "dependabot", "checkov", "zap", "inspector"} <= sources, sources
