"""Package artifacts built from frozen inputs match their committed goldens.

The layer restructure (SCN-2026-070) splits generators in Phases 3-8 without changing what they publish. These
goldens are the check: each package generator's pure build function runs on the frozen inputs in
tests/package/golden/inputs/, with a fixed clock and commit, and the result must equal
tests/package/golden/expected/<name>.json byte for byte.

A change that is meant to alter an artifact regenerates its golden in the same PR:

    UPDATE_GOLDENS=1 python -m pytest tests/package/test_package_goldens.py

and the diff of expected/ shows the reviewer exactly what changed.
"""

import importlib.util
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "package" / "golden"
INPUTS = GOLDEN / "inputs"
EXPECTED = GOLDEN / "expected"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
COMMIT = "0" * 40
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), next((REPO / "scripts").glob(f"*/{name}.py")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def inp(name):
    return json.loads((INPUTS / name).read_text())


def cpo():
    import _ocr_calendar
    return load("build-cpo").build(inp("offering.json"), inp("system-profile.json"), inp("ksi-signal.json"), NOW,
                                   COMMIT, "https://example.test/run", cal=_ocr_calendar.load(INPUTS / "ocr-calendar.json"))


def ocr():
    import _decisions
    import _ocr_calendar
    m = load("build-ocr")
    return m.build_ocr(inp("vdr-report.json"), _decisions.load(INPUTS / "decisions.json"),
                       m._scn_rows(str(INPUTS / "scn-register.csv")), inp("ksi-signal.json")["signal_id"], NOW,
                       _ocr_calendar.load(INPUTS / "ocr-calendar.json"))


def scn():
    m = load("build-scn")
    return m.build(m.read_register(INPUTS / "scn-register.csv"), inp("ksi-signal.json")["signal_id"], NOW, COMMIT,
                   scn_dir=INPUTS / "scn")


def cr26_vdr():
    import _decisions
    vdt, avi, mrh = load("build-cr26-vdr").build(inp("vdr-report.json"), _decisions.load(INPUTS / "decisions.json"),
                                                 None, None, None, NOW)
    return {"vdt": vdt, "avi": avi, "mrh": mrh}


def cbom():
    m = load("build-cbom")
    cert = (m.parse_certificate((INPUTS / "served-cert.der").read_bytes()), inp("served-cert-info.json"))
    return m.build(inp("ksi-signal.json"), inp("crypto-assets.json"), inp("offering.json"), cert, NOW, COMMIT)


def scg():
    history = [{"date": "2026-12-19", "commit": COMMIT, "change": "golden input"}]
    return load("build-scg").build(inp("secure-configuration.json"), inp("offering.json").get("cryptographic_modules", []),
                                   history)


ARTIFACTS = {"cpo": cpo, "ocr": ocr, "scn": scn, "cr26-vdr": cr26_vdr, "cbom": cbom, "scg": scg}


def render(doc):
    return json.dumps(doc, indent=2, sort_keys=True, default=str) + "\n"


@pytest.mark.parametrize("name", sorted(ARTIFACTS))
def test_the_artifact_matches_its_golden(name):
    got = render(ARTIFACTS[name]())
    path = EXPECTED / f"{name}.json"
    if os.environ.get("UPDATE_GOLDENS"):
        path.write_text(got)
    assert path.exists(), f"no golden for {name}; run with UPDATE_GOLDENS=1 to create it"
    assert got == path.read_text(), f"{name} differs from its golden; if intended, regenerate it with UPDATE_GOLDENS=1"


def test_a_changed_input_changes_the_result():
    """The goldens can fail: a different clock gives a different CPO."""
    import _ocr_calendar
    later = load("build-cpo").build(inp("offering.json"), inp("system-profile.json"), inp("ksi-signal.json"),
                                    datetime(2027, 6, 1, tzinfo=timezone.utc), COMMIT, "https://example.test/run",
                                    cal=_ocr_calendar.load(INPUTS / "ocr-calendar.json"))
    assert render(later) != (EXPECTED / "cpo.json").read_text()
