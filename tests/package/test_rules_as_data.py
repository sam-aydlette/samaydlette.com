"""Rules as data (REQ-RUL-1, REQ-RUL-2; Appendix B T19).

Remediation timeframes are read from FedRAMP's machine-readable rules at a
pinned version and never typed into code. The pin is published in the report.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RULES_DIR = REPO / "infrastructure" / "schemas" / "fedramp-rules"
BAD = REPO / "tests" / "package" / "fixtures" / "rules-bad"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


rules = _load("_rules", "scripts/package/_rules.py")


def _independent_matrix():
    """Read the Class C matrix straight from the vendored file, independently of _rules."""
    d = json.loads((RULES_DIR / "fedramp-consolidated-rules.json").read_text())
    pt = d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-PVR"]["varies_by_class"]["c"]["pain_timeframes"]
    out = {}
    for n, cells in pt.items():
        for key, cell in cells.items():
            lev, irv = {"irv_lev": (True, True), "nirv_lev": (True, False), "nlev": (False, None)}[key]
            for i in ((True, False) if irv is None else (irv,)):
                out[(f"N{n}", lev, i)] = cell["timeframe_num"]
    return out


def test_t19_timeframes_equal_the_pinned_rules():
    assert rules.class_timeframes(RULES_DIR) == _independent_matrix()


def test_t19_n1_has_no_timeframe():
    m = rules.class_timeframes(RULES_DIR)
    assert not any(k[0] == "N1" for k in m)


def test_t19_no_timeframe_matrix_is_typed_into_the_builder():
    src = (REPO / "scripts" / "package" / "build-vdr-report.py").read_text()
    assert "CLASS_C_SLA_DAYS" not in src
    # No literal (pain, lev, irv) -> days table survives anywhere in the builder.
    assert not re.search(r'\("N[1-5]",\s*(True|False),\s*(True|False)\)\s*:\s*\d+', src)


def test_max_accepted_and_evaluation_windows_come_from_rules():
    assert rules.max_accepted_days(RULES_DIR) == 192
    assert rules.evaluation_days(RULES_DIR) == 5


def test_missing_class_c_matrix_fails_closed():
    with pytest.raises(SystemExit):
        rules.class_timeframes(BAD / "missing-class-c")


def test_hash_mismatch_fails_closed():
    with pytest.raises(SystemExit):
        rules.load_rules(BAD / "hash-mismatch")


def test_pin_is_published_by_the_builder():
    vdr = _load("vdr", "scripts/package/build-vdr-report.py")
    pin = vdr.rules_pin()
    sources = json.loads((RULES_DIR / "SOURCES.json").read_text())
    assert pin["commit"] == sources["commit"] and len(pin["commit"]) == 40
    assert pin["sha256"] == sources["sha256"] and pin["version"] == sources["version"]


def test_builder_lookup_uses_the_rules():
    vdr = _load("vdr", "scripts/package/build-vdr-report.py")
    for (pain, lev, irv), days in _independent_matrix().items():
        assert vdr.class_sla_days(pain, lev, irv) == days
    assert vdr.class_sla_days("N1", True, True) is None


def test_triage_rego_reads_the_rules_and_restates_none():
    """policies/triage.rego reads timeframes from data.rules (T7); it carries no table of its own."""
    src = (REPO / "policies" / "triage.rego").read_text()
    assert not re.findall(r'"N[1-5]\|', src)
    assert 'data.rules.FRR.VDR.data.all.TFR["VDR-TFR-PVR"]' in src
    assert 'data.rules.FRR.VER.data.all.TFR["VER-TFR-MAV"]' in src


# --- FRC-CSO-FCP: the class comes from the system profile ----------------------------------

def _profile(tmp_path, value):
    p = tmp_path / "system-profile.json"
    p.write_text(json.dumps({"fedramp_class": value}))
    return p


def test_the_class_is_read_from_the_system_profile():
    profile = json.loads((REPO / "data" / "system-profile.json").read_text())
    assert rules.cert_class() == profile["fedramp_class"].removeprefix("Class ").lower()


@pytest.mark.parametrize("value", ["Class E", "C", "class c", "", None])
def test_a_profile_class_that_is_not_a_fedramp_class_stops_the_build(tmp_path, value):
    with pytest.raises(SystemExit, match="fedramp_class"):
        rules.cert_class(_profile(tmp_path, value))


def test_another_class_changes_the_timeframes_and_windows(monkeypatch, tmp_path):
    c = rules.class_timeframes(RULES_DIR)
    b = rules.class_timeframes(RULES_DIR, cls="b")
    assert b != c and set(b) == set(c)
    monkeypatch.setattr(rules, "PROFILE", _profile(tmp_path, "Class B"))
    assert rules.class_timeframes(RULES_DIR) == b
    assert rules.evaluation_days(RULES_DIR) == 7


def test_another_class_changes_the_rules_that_apply():
    c = set(rules.applicable_provider_rules(RULES_DIR, cls="c"))
    a = set(rules.applicable_provider_rules(RULES_DIR, cls="a"))
    assert a and a != c


def test_the_triage_policy_takes_the_class_from_the_profile(monkeypatch, tmp_path):
    vdr = _load("vdr_fcp", "scripts/package/build-vdr-report.py")
    c = vdr.class_sla_days("N2", True, True)
    monkeypatch.setattr(vdr._rules, "PROFILE", _profile(tmp_path, "Class B"))
    b = vdr.class_sla_days("N2", True, True)
    assert b == rules.class_timeframes(RULES_DIR, cls="b")[("N2", True, True)] and b != c


def _corpus(tmp_path, rule):
    """A one-rule corpus in a 20x Program Class C provider subset, pinned so the
    loader accepts it."""
    import hashlib
    doc = {"FRR": {"ZZZ": {
        "info": {"subsets": {"CSO": {"applicability": {
            "types": ["20x"], "paths": ["Program"], "classes": ["B", "C"], "affects": ["Providers"]}}}},
        "data": {"all": {"CSO": {"ZZZ-CSO-ONE": rule}}}}}}
    raw = json.dumps(doc).encode()
    (tmp_path / "fedramp-consolidated-rules.json").write_bytes(raw)
    (tmp_path / "SOURCES.json").write_text(json.dumps({
        "repository": "test", "commit": "0" * 40, "version": "test",
        "sha256": hashlib.sha256(raw).hexdigest()}))
    return tmp_path


def test_a_class_entry_inherits_the_fields_it_does_not_name(tmp_path):
    # CR26.v33: an override replaces only the fields it names.
    d = _corpus(tmp_path, {"affects": ["Providers"], "force": "SHOULD", "statement": "common",
                           "varies_by_class": {"c": {"statement": "class c"}}})
    assert rules.applicable_provider_rules(d, cls="c")["ZZZ-CSO-ONE"] == {"family": "ZZZ", "subset": "CSO", "name": "", "statement": "class c", "force": "SHOULD"}
    assert rules.applicable_provider_rules(d, cls="b")["ZZZ-CSO-ONE"]["statement"] == "common"


def test_a_class_entry_can_exclude_or_include_a_rule(tmp_path):
    base = {"affects": ["Providers"], "force": "MUST", "statement": "s"}
    (tmp_path / "off").mkdir()
    off = _corpus(tmp_path / "off", {**base, "varies_by_class": {"c": {"applicable": False}}})
    with pytest.raises(SystemExit, match="no provider rules apply"):
        rules.applicable_provider_rules(off, cls="c")
    assert "ZZZ-CSO-ONE" in rules.applicable_provider_rules(off, cls="b")
    (tmp_path / "on").mkdir()
    on = _corpus(tmp_path / "on", {**base, "varies_by_class": {"d": {"applicable": True}}})
    assert "ZZZ-CSO-ONE" in rules.applicable_provider_rules(on, cls="d")


def test_a_window_inherits_its_unit_from_the_rule(tmp_path):
    d = _corpus(tmp_path, {"affects": ["Providers"], "force": "SHOULD", "statement": "s",
                           "timeframe_type": "days", "varies_by_class": {"c": {"timeframe_num": 5}}})
    assert rules._class_or_flat(rules.load_rules(d)[0]["FRR"]["ZZZ"]["data"]["all"]["CSO"]["ZZZ-CSO-ONE"],
                                "ZZZ-CSO-ONE", "c") == 5
