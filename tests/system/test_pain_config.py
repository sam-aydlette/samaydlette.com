"""Governed impact configuration (REQ-PAI-1, REQ-PAI-4, REQ-PAI-7).

Pins the committed config to the method's default tables and the loader's
fail-closed validation. The FedRAMP remediation-day matrix is NOT here: it is
read from the pinned rules.
"""
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / "infrastructure" / "schemas" / "vdr-pain-config.json"


def _vdr():
    spec = importlib.util.spec_from_file_location("vdr", REPO / "scripts" / "package" / "build-vdr-report.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


vdr = _vdr()


def test_committed_config_loads_and_validates():
    cfg, sha = vdr.load_pain_config(str(CONFIG))
    assert len(sha) == 64
    assert cfg["version"]


def test_the_combining_table_is_the_methods_default():
    """A critical component takes the flaw's own band; each tier below takes one band less."""
    cfg, _ = vdr.load_pain_config(str(CONFIG))
    bands = list(vdr.BANDS)
    for i, band in enumerate(bands):
        for k, tier in enumerate(("critical", "high", "moderate", "low")):
            assert cfg["combining_table"][band][tier] == bands[max(0, i - k)], (band, tier)


def test_the_scale_mapping_is_the_methods_default():
    cfg, _ = vdr.load_pain_config(str(CONFIG))
    assert cfg["scale_mapping"] == {
        "Low": {"none": "N0", "one": "N1", "many": "N1"},
        "Medium": {"none": "N0", "one": "N2", "many": "N2"},
        "High": {"none": "N0", "one": "N3", "many": "N4"},
        "Critical": {"none": "N0", "one": "N4", "many": "N5"},
    }


def test_the_band_floors_are_the_cvss_qualitative_scale():
    cfg, _ = vdr.load_pain_config(str(CONFIG))
    assert cfg["severity_band_floors"] == {"Critical": 9.0, "High": 7.0, "Medium": 4.0, "Low": 0.0}


def _broken(tmp_path, mutate):
    cfg = json.loads(CONFIG.read_text())
    mutate(cfg)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(cfg))
    return str(bad)


@pytest.mark.parametrize("mutate", [
    lambda c: c["combining_table"]["High"].pop("low"),
    lambda c: c["combining_table"]["High"].__setitem__("low", "Severe"),
    lambda c: c["scale_mapping"]["Critical"].__setitem__("many", "N9"),
    lambda c: c["scale_mapping"]["Low"].pop("none"),
    lambda c: c["severity_band_floors"].__setitem__("High", 9.5),
    lambda c: c["scanner_severity_to_band"].__setitem__("HIGH", "Bad"),
], ids=["table-missing-tier", "table-not-a-band", "scale-off-the-rules", "scale-missing-scope",
        "floors-not-ascending", "fallback-not-a-band"])
def test_loader_fails_closed_on_a_broken_table(tmp_path, mutate):
    with pytest.raises(SystemExit):
        vdr.load_pain_config(_broken(tmp_path, mutate))


def test_loader_fails_closed_on_missing_file(tmp_path):
    with pytest.raises(SystemExit):
        vdr.load_pain_config(str(tmp_path / "does-not-exist.json"))


def test_loader_fails_closed_on_missing_required_key(tmp_path):
    cfg = json.loads(CONFIG.read_text())
    del cfg["epss_threshold"]
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit):
        vdr.load_pain_config(str(bad))


@pytest.mark.parametrize("rationale", [None, "", "   ", 0.1])
def test_loader_fails_closed_without_a_threshold_rationale(tmp_path, rationale):
    """The threshold is a risk-tolerance decision; it never ships without its reason."""
    cfg = json.loads(CONFIG.read_text())
    if rationale is None:
        del cfg["epss_threshold_rationale"]
    else:
        cfg["epss_threshold_rationale"] = rationale
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit):
        vdr.load_pain_config(str(bad))


def test_committed_config_matches_its_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((CONFIG.parent / "vdr-pain-config.schema.json").read_text())
    jsonschema.validate(json.loads(CONFIG.read_text()), schema)
