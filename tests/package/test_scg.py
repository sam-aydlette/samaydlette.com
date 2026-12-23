"""The Secure Configuration Guide (SCG-CSO-RSC, SCG-ENH-MRG, CMU-CSO-CMD).

scripts/package/build-scg.py publishes the guide from data/secure-configuration.json and
the cryptographic modules in data/cds/offering.json. Each test breaks one input
and shows the build refuses it.
"""

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "package" / "build-scg.py"
_spec = importlib.util.spec_from_file_location("build_scg", SCRIPT)
scg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scg)

REG = json.loads((REPO / "data" / "secure-configuration.json").read_text())
MODULES = json.loads((REPO / "data" / "cds" / "offering.json").read_text())["cryptographic_modules"]
CHECKS = scg.known_checks()


def _errors(reg=None, modules=None):
    return scg.validate(reg or REG, MODULES if modules is None else modules, CHECKS)


def test_the_committed_register_and_modules_are_complete():
    assert _errors() == []


def test_every_cited_check_exists_and_the_runtime_ids_are_read():
    assert {"root_mfa_disabled", "user_pool_mfa_not_required", "github.settings"} <= CHECKS


def test_a_setting_without_a_recommended_value_is_refused():
    reg = copy.deepcopy(REG)
    reg["settings"][0]["recommended"] = " "
    assert any("has no recommended" in e for e in _errors(reg))


def test_a_setting_citing_an_unknown_check_is_refused():
    reg = copy.deepcopy(REG)
    reg["settings"][0]["checked_by"] = ["no_such_check"]
    assert any("unknown check 'no_such_check'" in e for e in _errors(reg))


@pytest.mark.parametrize("report", ["inactive_access_keys", [""], [1]])
def test_a_setting_reporting_something_other_than_fact_names_is_refused(report):
    reg = copy.deepcopy(REG)
    next(s for s in reg["settings"] if s["id"] == "access-key-age")["expected"]["report"] = report
    assert any("expected.report" in e for e in _errors(reg))


def test_a_setting_for_an_unknown_account_is_refused():
    reg = copy.deepcopy(REG)
    reg["settings"][0]["account"] = "nobody"
    assert any("unknown account 'nobody'" in e for e in _errors(reg))


def test_a_guide_without_a_top_level_setting_is_refused():
    reg = copy.deepcopy(REG)
    for s in reg["settings"]:
        s["operable_by"] = "privileged"
    assert any("top-level" in e for e in _errors(reg))


def test_a_module_without_a_validation_status_is_refused():
    mods = copy.deepcopy(MODULES)
    del mods[0]["cmvp"]
    assert any("has no CMVP status" in e for e in _errors(modules=mods))


def test_a_module_marked_validated_without_a_certificate_is_refused():
    mods = copy.deepcopy(MODULES)
    v = next(m for m in mods if m["cmvp"]["status"] == "validated")
    del v["cmvp"]["certificate"]
    assert any("without a certificate" in e for e in _errors(modules=mods))


def test_the_release_history_is_the_registers_git_log():
    hist = scg.release_history()
    assert hist and all(h["date"] and len(h["commit"]) == 40 for h in hist)


def test_a_register_with_no_history_is_refused(tmp_path):
    untracked = tmp_path / "x.json"
    untracked.write_text("{}")
    with pytest.raises(SystemExit, match="no git history"):
        scg.release_history(untracked)


def test_the_built_guide_names_its_rules_history_and_where_to_obtain_it(tmp_path):
    out, md = tmp_path / "g.json", tmp_path / "g.md"
    r = subprocess.run([sys.executable, str(SCRIPT), "--output", str(out), "--md-output", str(md)],
                       capture_output=True, text=True, cwd=REPO)
    if "shallow clone" in r.stderr:
        pytest.skip("shallow clone")
    assert r.returncode == 0, r.stderr
    g = json.loads(out.read_text())
    assert g["version"] == REG["version"] and g["release_history"]
    assert {"SCG-CSO-RSC", "SCG-ENH-MRG", "CMU-CSO-CMD"} <= set(g["rules"])
    # The rules about customers' top-level and privileged accounts are Not Applicable: none exist.
    assert not {"SCG-CSO-SDF", "SCG-ENH-CMP", "SCG-ENH-VRH"} & set(g["rules"])
    assert g["how_to_obtain_and_use"]["obtain"][0].endswith("/.well-known/secure-configuration-guide.json")
    assert len(g["settings"]) == len(REG["settings"])
    text = md.read_text()
    assert "How to obtain and use" in text and "not checked live" in text and "#4884" in text
    # The guide proper comes first; the provider's own baseline is labelled as not customer settings.
    assert text.index("## For customers") < text.index("## Provider hardening baseline (not customer settings)")
    assert list(g).index("customer") < list(g).index("accounts")
    mfa = next(s for s in g["customer"]["settings"] if s["id"] == "customer-mfa")
    assert mfa["expected"]["assert"] == [{"fact": "mfa_configuration", "op": "eq", "value": "ON"}]


def test_the_cpo_links_the_published_guide():
    off = json.loads((REPO / "data" / "cds" / "offering.json").read_text())
    assert off["secure_configuration_guidance_url"] == "https://samaydlette.com/.well-known/secure-configuration-guide.md"


# --- the machine-comparable form (SCG-ENH-MRG) ---------------------------------------

def _setting(sid):
    reg = copy.deepcopy(REG)
    return reg, next(s for s in reg["settings"] if s["id"] == sid)


def test_every_setting_has_a_machine_comparable_expected_value():
    assert all(s["expected"]["source"] in scg.SOURCES for s in REG["settings"])


def test_a_setting_without_an_expected_source_is_refused():
    reg, s = _setting("root-mfa")
    del s["expected"]
    assert any("no expected.source" in e for e in _errors(reg))


def test_an_unknown_operator_is_refused():
    reg, s = _setting("root-mfa")
    s["expected"]["assert"][0]["op"] = "roughly"
    assert any("op 'roughly'" in e for e in _errors(reg))


def test_a_not_observed_setting_must_say_why():
    reg, s = _setting("github-owner-mfa")
    s["expected"]["reason"] = ""
    assert any("not observed without a reason" in e for e in _errors(reg))


def test_a_github_fact_the_nightly_does_not_read_is_refused():
    reg, s = _setting("prod-reviewer")
    s["expected"]["assert"][0]["fact"] = "owner_2fa"
    assert any("GitHub fact 'owner_2fa'" in e for e in _errors(reg))


def test_a_runtime_setting_must_select_an_inventory_type():
    reg, s = _setting("root-mfa")
    del s["expected"]["select"]
    assert any("selects no inventory type" in e for e in _errors(reg))


# --- the guide proper: what a customer gets (SCG-CSO-RSC, FRD-TLA) -----------------

def test_a_register_without_a_customer_section_is_refused():
    reg = copy.deepcopy(REG)
    del reg["customer"]
    assert "the register has no customer section" in _errors(reg)


def test_the_customer_section_must_say_whether_customers_get_top_level_accounts():
    reg = copy.deepcopy(REG)
    reg["customer"]["top_level_administrative_accounts"] = ""
    assert any("no top_level_administrative_accounts" in e for e in _errors(reg))


def test_a_customer_setting_neither_compared_nor_explained_is_refused():
    reg = copy.deepcopy(REG)
    s = next(s for s in reg["customer"]["settings"] if s.get("not_observed"))
    del s["not_observed"]
    assert any("neither a baseline setting nor a not_observed reason" in e for e in _errors(reg))


def test_a_customer_setting_naming_an_unknown_baseline_is_refused():
    reg = copy.deepcopy(REG)
    s = next(s for s in reg["customer"]["settings"] if s.get("baseline"))
    s["baseline"] = "no-such-setting"
    assert any("unknown baseline setting 'no-such-setting'" in e for e in _errors(reg))
