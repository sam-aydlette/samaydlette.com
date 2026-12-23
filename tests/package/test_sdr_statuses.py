"""The SDR's FedRAMP-shaped statuses (scripts/package/build-sdr.py: build_fedramp, status_summary)."""

import copy
import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
import _frr  # noqa: E402
import _ksi_methods  # noqa: E402
import _rules  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_sdr", REPO / "scripts" / "package" / "build-sdr.py")
assert _spec and _spec.loader
sdr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sdr)

_cpo_spec = importlib.util.spec_from_file_location("build_cpo", REPO / "scripts" / "package" / "build-cpo.py")
assert _cpo_spec and _cpo_spec.loader
cpo = importlib.util.module_from_spec(_cpo_spec)
_cpo_spec.loader.exec_module(cpo)


def _ksi(status, passing, failing=()):
    methods = [{"method": "opa:versioning_disabled", "stage": "plan", "passed": True}][:passing]
    return {"status": status, "passing": passing, "failing": list(failing), "unjudged": [], "methods": methods}


@pytest.fixture(scope="module")
def inputs():
    ksis = {k: _ksi("Not Demonstrated", 0) for k in _ksi_methods.catalog_ksis()}
    ksis["KSI-RPL-ABO"] = _ksi("Implemented", 2) | {"methods": [
        {"method": "opa:versioning_disabled", "stage": "plan", "passed": True},
        {"method": "check:grype", "stage": "nightly", "passed": True}]}
    ksis["KSI-CNA-ULN"] = _ksi("Partially Implemented", 1)
    ksis["KSI-SVC-SIN"] = _ksi("Not Demonstrated", 1, ["opa:weak_tls@live"])
    ksis["KSI-SVC-RUD"] = _ksi("Not Applicable", 0)
    return _frr.load(), _rules.applicable_provider_rules(), {"ksis": ksis, "short": [], "findings": []}, \
        _ksi_methods.load_methods()


def test_the_published_record_validates_and_names_fedramps_schema(inputs):
    # FRC-CSO-JSN: the published SDR carries repo fields beside the FedRAMP section;
    # the whole document must still validate and name the schema.
    fed = sdr.build_fedramp(*inputs)
    published = {"record_type": "security-decision-record", "status_summary": {}, "rule_records": [],
                 **{k: v for k, v in fed.items() if k != "$schema"}}
    doc = sdr.publishable(published, fed)
    assert doc["$schema"] == fed["$schema"] and doc["$schema"].endswith("fedramp-security-decision-record-schema-2026-06-24.json")
    with pytest.raises(SystemExit, match="published record does not match"):
        sdr.publishable({k: v for k, v in published.items() if k != "fedRampRequirements"}, fed)


def test_the_fedramp_section_validates_against_fedramps_schema(inputs):
    doc = sdr.build_fedramp(*inputs)
    assert len(doc["fedRampRequirements"]) == 161
    assert len(doc["keySecurityIndicators"]) == 46


def test_rule_statuses_map_to_fedramps_enum_and_keep_ours(inputs):
    items = {i["frrID"]: i for i in sdr.build_fedramp(*inputs)["fedRampRequirements"]}
    for rec in inputs[0]["records"]:
        item = items[rec["frr_id"]]
        assert item["statusDetail"]["status"] == rec["status"]
        if rec["status"] == "Not Applicable":
            assert "frrImplementationStatus" not in item
        elif rec["status"] == "Implemented":
            assert item["frrImplementationStatus"] == "Implemented"
        elif rec["status"] == "Partially Implemented":
            assert item["frrImplementationStatus"] == "Partially Implemented"
            text = item["frrImplementation"][0]  # SDR-CSO-FRR: both explanations, the risk specific to the rule
            assert f"Met: {rec['partial']['met']}" in text
            assert f"Reason not fully implemented: {rec['partial']['reason']}" in text
            assert f"Resulting risk to customers: {rec['partial']['risk']}" in text and sdr.NOT_FOLLOWED_RISK not in text
        else:
            assert item["frrImplementationStatus"] == "Not Implemented"


def test_ksi_statuses_map_to_fedramps_enum(inputs):
    items = {i["ksiId"]: i for i in sdr.build_fedramp(*inputs)["keySecurityIndicators"]}
    assert items["KSI-RPL-ABO"]["ksiImplementationStatus"] == "Implemented"
    assert items["KSI-CNA-ULN"]["ksiImplementationStatus"] == "Partially Implemented"
    assert items["KSI-SVC-SIN"]["ksiImplementationStatus"] == "Not Implemented"
    assert "ksiImplementationStatus" not in items["KSI-SVC-RUD"]
    assert items["KSI-RPL-ABO"]["ksiTests"] == ["opa:versioning_disabled@plan", "check:grype@nightly"]
    assert [e["evidenceLocation"] for e in items["KSI-RPL-ABO"]["ksiEvidence"]] == [
        "https://samaydlette.com/.well-known/ksi-signal.json",
        "https://samaydlette.com/.well-known/vdr-status.json"]


_APM_CUT = {"ksi_id": "KSI-IAM-APM", "status": "Partially Implemented",
            "partial": {"met": "MFA everywhere.", "missing": "Phishing resistance.",
                        "reason": "No keys yet.", "risk": "Relayed codes.", "plan": "FIDO keys.",
                        "by": "2027-01-31"},
            "approval": {"by": "Sam Aydlette", "on": "2026-12-11"}}


def _apm(inputs, ksi):
    frr, applicable, result, methods = inputs
    result = copy.deepcopy(result)
    result["ksis"]["KSI-IAM-APM"] = ksi
    items = sdr.build_fedramp(frr, applicable, result, methods, scope_cuts={"KSI-IAM-APM": _APM_CUT})
    return {i["ksiId"]: i for i in items["keySecurityIndicators"]}["KSI-IAM-APM"]


def test_a_partially_implemented_ksi_publishes_its_plan_under_the_same_status(inputs):
    item = _apm(inputs, _ksi("Partially Implemented", 1) | {"passing": 2})
    assert item["ksiImplementationStatus"] == item["statusDetail"]["status"] == "Partially Implemented"
    text = " ".join(item["ksiImplementation"])
    assert "Missing: Phishing resistance." in text and "Plan to Implemented: FIDO keys." in text
    assert "Target date: 2027-01-31." in text
    assert "Reason not fully implemented: No keys yet." in text
    assert "Resulting risk to customers: Relayed codes." in text and sdr.NOT_FOLLOWED_RISK not in text
    assert "Plan accepted by a senior official: Sam Aydlette, 2026-12-11." in item["ksiValidation"]


def test_a_partially_implemented_ksi_without_a_plan_says_so(inputs):
    frr, applicable, result, methods = inputs
    items = {i["ksiId"]: i for i in sdr.build_fedramp(frr, applicable, result, methods, scope_cuts={})[
        "keySecurityIndicators"]}
    assert items["KSI-CNA-ULN"]["ksiImplementationStatus"] == "Partially Implemented"
    assert "No approved plan to Implemented is recorded." in " ".join(items["KSI-CNA-ULN"]["ksiImplementation"])


def test_every_ksi_publishes_the_status_the_policy_decided(inputs):
    items = sdr.build_fedramp(*inputs)["keySecurityIndicators"]
    for i in items:
        st = i["statusDetail"]["status"]
        if st in ("Implemented", "Partially Implemented"):
            assert i["ksiImplementationStatus"] == st
        elif st != "Not Applicable":
            assert i["ksiImplementationStatus"] == "Not Implemented"


def test_a_status_outside_fedramps_enum_fails_the_build(inputs, monkeypatch):
    monkeypatch.setitem(sdr.FRR_FEDRAMP_STATUS, "Not Demonstrated", "Coming soon")
    with pytest.raises(SystemExit, match="FedRAMP's schema"):
        sdr.build_fedramp(*inputs)


def test_the_summary_counts_every_rule_and_ksi(inputs):
    frr, applicable, ksi, _ = inputs
    s = sdr.status_summary(frr, applicable, ksi)
    assert s["rules"]["rules"] == 161
    assert s["ksis"]["total"] == 46
    assert s["ksis"]["by_status"]["Implemented"] == 1


def test_every_rule_not_followed_states_its_risk_and_acceptance(inputs):
    items = {i["frrID"]: i for i in sdr.build_fedramp(*inputs)["fedRampRequirements"]}
    for rec in inputs[0]["records"]:
        item = items[rec["frr_id"]]
        assert item["frrAssessment"] == [sdr.NO_INDEPENDENT_WORK]
        accepted = [v for v in item["frrValidation"] if "senior official" in v]
        signed = rec.get("approval") or rec.get("acceptance")
        if rec["status"] == "Implemented":
            assert not accepted and "Resulting risk" not in item["frrImplementation"][0]
        else:
            assert "Resulting risk" in item["frrImplementation"][0]
            assert accepted == ([f"Reason accepted by a senior official: {signed['by']}, {signed['on']}."]
                                if signed else ["The reason has not been accepted by a senior official."])


def test_the_control_record_gives_the_registers_reason_for_no_independent_work(inputs):
    ivv = next(r for r in inputs[0]["records"] if r["frr_id"] == "IVV-CSO-FIA")
    assert ivv["status"] == "Impractical"
    assert ", ".join(ivv["impractical"]["reasons"]) in sdr.NO_IVV
    assert "not applicable" not in sdr.NO_IVV.lower()


def test_the_package_overview_gives_the_registers_reason_for_no_independent_assessment(inputs):
    icp = next(r for r in inputs[0]["records"] if r["frr_id"] == "IVV-CSO-ICP")
    assert icp["status"] == "Impractical"
    assert ", ".join(icp["impractical"]["reasons"]) in cpo.NO_INDEPENDENT_ASSESSMENT
    assert "n/a" not in cpo.NO_INDEPENDENT_ASSESSMENT.lower()


def test_a_downgraded_status_is_a_regression(inputs):
    doc = sdr.build_fedramp(*inputs)
    previous = {"metadata": {"last_updated": "2026-11-08"}, **doc}
    assert sdr.compare_statuses(previous, doc) == {"compared": True, "compared_with": "2026-11-08", "items": []}
    worse = copy.deepcopy(doc)
    next(i for i in worse["keySecurityIndicators"] if i["ksiId"] == "KSI-RPL-ABO")["statusDetail"]["status"] = "Not Demonstrated"
    assert sdr.compare_statuses(previous, worse)["items"] == [
        {"kind": "ksi", "id": "KSI-RPL-ABO", "from": "Implemented", "to": "Not Demonstrated"}]


@pytest.mark.parametrize("previous", [None, {}, [], {"fedRampRequirements": []}])
def test_no_previous_statuses_is_reported_not_read_as_clean(inputs, previous):
    out = sdr.compare_statuses(previous, sdr.build_fedramp(*inputs))
    assert out["compared"] is False and out["why"] and out["items"] == []


def test_the_readable_record_has_a_row_per_rule(inputs):
    doc = sdr.build_fedramp(*inputs)
    lines = sdr._rule_lines(doc)
    assert sum(1 for x in lines if x.startswith("| `")) == 161
