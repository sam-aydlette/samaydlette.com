"""The incident log (data/incidents.json, scripts/package/build-incident-log.py):
every entry is evaluated for FedRAMP reportability with a reason (IEC-CSO-EFR),
a reportable one is rated N5 until estimated (IEC-CSO-DPR), and an estimate
matches the rules' scale (IEC-CSO-EFI). Each bad entry below is the committed
register with one thing broken.
"""
import copy
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_incident_log", REPO / "scripts" / "package" / "build-incident-log.py")
log = importlib.util.module_from_spec(spec)
sys.modules["build_incident_log"] = log
spec.loader.exec_module(log)

REG = json.loads(log.INCIDENTS.read_text())
DECISIONS = log._decisions.records(log._decisions.load())
NOW = datetime(2027, 1, 15, tzinfo=timezone.utc)
SCALE = {("minimal", "one"): 1, ("minimal", "several"): 1, ("narrow", "one"): 2, ("narrow", "several"): 2,
         ("disruptive", "one"): 3, ("disruptive", "several"): 4,
         ("debilitating", "one"): 4, ("debilitating", "several"): 5}


@pytest.fixture
def reg():
    """The committed register with every entry back to a draft, so a test can decide one itself."""
    reg = copy.deepcopy(REG)
    for i in reg["incidents"]:
        i.pop("decided_by", None)
        i.pop("decided_on", None)
        i["drafted_by"] = "AI-drafted"
    return reg


def real(reg):
    return reg["incidents"][0]


def reportable(reg):
    """The second entry, made reportable here and estimated. No real one has been."""
    i = reg["incidents"][1]
    i["evaluation"].update(evaluated_at="2026-12-23T01:00:00Z", reportable=True)
    i["estimates"] = [{"estimated_at": "2026-12-23T02:00:00Z", "rating": 3, "customer_effect": "disruptive",
                       "agencies": "one", "reason": "A test estimate."}]
    return i


def check(reg, decisions=None):
    return log.validate(reg, decisions or DECISIONS, NOW)


def published(reg):
    return log.build(check(reg), "sig-1", NOW, "0" * 40)


def refused(reg, why, decisions=None):
    with pytest.raises(SystemExit, match=why):
        check(reg, decisions)


# --- the committed register ------------------------------------------------------------

def test_the_committed_register_builds_a_log_in_both_forms(tmp_path):
    sig = tmp_path / "ksi-signal.json"
    sig.write_text('{"signal_id": "sig-1"}')
    out, md = tmp_path / "i.json", tmp_path / "i.md"
    assert log.main(["--ksi-signal", str(sig), "--output", str(out), "--md-output", str(md)]) == 0
    doc, text = json.loads(out.read_text()), md.read_text()
    assert doc["signal_id"] == "sig-1"
    for said in ("no federal customer data", "no agency customers", "sent to FedRAMP or to any agency"):
        assert said in doc["notice"] and said in text
    for e in doc["incidents"]:
        assert f"## {e['id']}: {e['title']}" in text and e["evaluation"]["reason"] in text


def test_real_entries_use_the_dates_their_decision_records_give():
    for i in REG["incidents"]:
        for d in i["decision_records"]:
            assert i["detected_on"] == DECISIONS[d]["original_detection_date"]


# --- IEC-CSO-EFR: evaluated, with a reason ---------------------------------------------

@pytest.mark.parametrize("breakit, why", [
    (lambda i: i.pop("evaluation"), "missing .'evaluation'"),
    (lambda i: i["evaluation"].pop("reason"), "missing .'reason'"),
    (lambda i: i["evaluation"].update(reason="  "), "reason must be a non-empty"),
    (lambda i: i["evaluation"].update(reportable="no"), "reportable must be true or false"),
    (lambda i: i["evaluation"].update(evaluated_at="2026-11-01T00:00:00Z"), "out of order"),
    (lambda i: i["evaluation"].update(evaluated_at="2027-02-01T00:00:00Z"), "in the future"),
])
def test_an_incident_without_a_sound_evaluation_is_refused(reg, breakit, why):
    breakit(real(reg))
    refused(reg, why)


def test_a_decided_guardduty_finding_with_no_incident_entry_is_refused(reg):
    gone = real(reg)
    reg["incidents"].remove(gone)
    refused(reg, f"no incident entry evaluates the GuardDuty finding decided in {gone['decision_records'][0]}")


def test_one_entry_cannot_stand_for_several_guardduty_findings(reg):
    first, second = reg["incidents"][:2]
    first["decision_records"] += second["decision_records"]
    refused(reg, "each needs its own evaluation")


@pytest.mark.parametrize("rec", [
    {"applies_to": {"vuln_ids": ["guardduty-New-Finding-2027-01-02"]}},
    {"applies_to": {}, "source": {"detector": "Amazon GuardDuty (threat detection)"}},
])
def test_a_new_guardduty_decision_is_caught_by_its_id_or_its_detector(reg, rec):
    refused(reg, "decided in DEC-999", {**DECISIONS, "DEC-999": {"id": "DEC-999", **rec}})


def test_a_late_evaluation_shows_how_late_and_a_draft_shows_as_one(reg):
    i = real(reg)
    e = published(reg)["incidents"][0]
    assert e["state"] == log.DRAFT and e["decided_by"] is None
    assert e["evaluation"]["days_after_detection"] == 30 and "30 days after detection" in log.render_markdown(published(reg))
    i.update(decided_by=log._frr.OPERATOR, decided_on="2026-12-25")
    e = published(reg)["incidents"][0]
    assert e["state"] == "decided" and e["evaluation"]["days_after_detection"] == 32


@pytest.mark.parametrize("fields, why", [
    ({"decided_by": "AI-drafted", "decided_on": "2026-12-25"}, "only the operator"),
    ({"decided_by": log._frr.OPERATOR}, "go together"),
    ({"decided_by": log._frr.OPERATOR, "decided_on": "2026-11-23"}, "before its latest evaluation"),
])
def test_a_decision_nobody_made_is_refused(reg, fields, why):
    real(reg).update(fields)
    refused(reg, why)


def test_an_entry_nobody_stands_behind_is_refused(reg):
    real(reg).pop("drafted_by")
    refused(reg, "neither who drafted it nor who decided it")


# --- IEC-CSO-DPR: N5 until estimated ---------------------------------------------------

def test_a_reportable_incident_with_no_estimate_is_rated_n5(reg):
    reportable(reg)["estimates"] = []
    r = published(reg)["incidents"][1]["rating"]
    assert r["current"] == "N5" and len(r["history"]) == 1 and "IEC-CSO-DPR" in r["history"][0]["basis"]


def test_a_rating_cannot_be_set_except_by_an_estimate(reg):
    reportable(reg)["rating"] = 1
    refused(reg, "unknown .'rating'")


def test_the_default_comes_from_the_rule_text_and_a_reworded_rule_fails(monkeypatch):
    assert log._rules.default_incident_rating() == 5
    monkeypatch.setattr(log._rules, "_incident_rule", lambda *a: {"statement": "treat them as severe"})
    with pytest.raises(SystemExit, match="no longer states a default"):
        log._rules.default_incident_rating()


# --- IEC-CSO-EFI: the estimate matches the scale ---------------------------------------

def test_a_reportable_incident_goes_from_the_default_to_its_estimate(reg):
    i = reportable(reg)
    r = published(reg)["incidents"][1]["rating"]
    assert [h["rating"] for h in r["history"]] == ["N5", "N3"] and r["current"] == "N3"
    assert i["estimates"][0]["reason"] in r["history"][1]["basis"]


def test_the_scale_is_read_from_the_rules(monkeypatch):
    assert log._rules.incident_rating_scale() == SCALE
    monkeypatch.setattr(log._rules, "_incident_rule", lambda *a: {"following_information_bullets": [
        "**N1** for a likely minimal customer effect on 1 or more agencies."]})
    with pytest.raises(SystemExit, match="does not rate every customer effect"):
        log._rules.incident_rating_scale()


@pytest.mark.parametrize("effect, agencies", sorted(SCALE))
def test_only_the_scales_rating_is_accepted(reg, effect, agencies):
    e = reportable(reg)["estimates"][0]
    for n in range(1, 6):
        e.update(customer_effect=effect, agencies=agencies, rating=n)
        if n == SCALE[(effect, agencies)]:
            check(reg)
        else:
            refused(reg, f"is N{SCALE[(effect, agencies)]} under IEC-CSO-EFI, not {n}")


@pytest.mark.parametrize("breakit, why", [
    (lambda e: e.update(reason=""), "reason must be a non-empty"),
    (lambda e: e.update(rating=True, customer_effect="minimal"), "not True"),
    (lambda e: e.update(customer_effect="mild"), "must be one of"),
    (lambda e: e.update(estimated_at="2026-12-22T00:00:00Z"), "before the evaluation"),
])
def test_an_unsound_estimate_is_refused(reg, breakit, why):
    breakit(reportable(reg)["estimates"][0])
    refused(reg, why)


def test_an_incident_that_is_not_reportable_carries_no_rating(reg):
    real(reg)["estimates"] = reportable(reg)["estimates"]
    refused(reg, "carries no Incident Rating")
    real(reg)["estimates"] = []
    assert published(reg)["incidents"][0]["rating"] is None


# --- nothing is invented ----------------------------------------------------------------

def test_a_real_entry_with_a_placeholder_cve_is_refused(reg):
    real(reg)["evaluation"]["reason"] += " Exploited through CVE-2099-0001."
    refused(reg, "CVE-2099-0001.*none of its decision records covers")


def test_a_real_entry_naming_a_decision_that_does_not_exist_is_refused(reg):
    real(reg)["decision_records"].append("DEC-998")
    refused(reg, "do not exist.*DEC-998")


def test_a_missing_register_stops_the_build(tmp_path):
    with pytest.raises(SystemExit, match="cannot read the register"):
        log.main(["--incidents", str(tmp_path / "none.json"), "--output", str(tmp_path / "o")])
    assert not (tmp_path / "o").exists()
