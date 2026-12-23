"""KSI method count: facts (scripts/package/_ksi_methods.py), decision (policies/compliance/ksi.rego)."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
import _ksi_methods as km  # noqa: E402

NOW = datetime(2026, 11, 7, 12, tzinfo=timezone.utc)
FEEDS = [{"feed": f, "status": "ok"} for f in ("grype", "dependabot", "checkov")]


def _iso(hours_ago):
    return (NOW - timedelta(hours=hours_ago)).isoformat().replace("+00:00", "Z")


def _signal(results, emitted_hours_ago=1, divergence="converged"):
    """A KSI signal with one S3 bucket validated per entry of `results` (rule IDs that fired)."""
    comps, vals = [], []
    for i, fired in enumerate(results):
        cid = f"aws::object_store::b{i}"
        comps.append({"component_id": cid, "attributes": {"tf_type": "aws_s3_bucket"}})
        vals.append({"policy": {"id": "terraform.compliance"}, "result": "fail" if fired else "pass",
                     "component_refs": [cid], "violations": [{"id": r} for r in fired]})
    return {"emitted_at": _iso(emitted_hours_ago), "components": comps, "validations": vals,
            "divergence": {"status": divergence}}


def _inputs(**over):
    base = {
        "deploy_signal": _signal([[]]),
        "vdr": {"methodology": {"detection": {"feeds": FEEDS}}},
        "beacon": {"finished_at": _iso(2), "reconcile": "success", "detection": {"feeds": FEEDS}},
        "runtime_signal": _signal([[]]),
    }
    base.update(over)
    return base


def _status(**over):
    return km.decide(km.facts(now=NOW, **_inputs(**over)))


# --- registers -------------------------------------------------------------------

def test_the_committed_registers_load():
    known = km.catalog_ksis()
    assert len(known) == 46
    assert {m["key"] for m in km.load_methods(known=known)} == {
        "grype", "dependabot", "checkov", "inspector", "access-analyzer", "runtime-divergence", "reconcile",
        "plan-gate"}
    scope = {e["ksi_id"]: e for e in km.load_applicability(known=known)}
    assert {k: (e["status"], e["approved"]) for k, e in scope.items()} == {
        "KSI-SVC-RUD": ("Not Applicable", True),
        "KSI-CED-RAT": ("Impractical", True),
        "KSI-PIY-RES": ("Impractical", True),
        "KSI-IAM-APM": ("Partially Implemented", True),
        **{k: ("Partially Implemented", True) for k in (
            "KSI-CMT-RMV", "KSI-CMT-VTD", "KSI-IAM-SNU", "KSI-MLA-LET", "KSI-MLA-OSM", "KSI-SVC-ASM",
            "KSI-SVC-PRR")}}
    assert scope["KSI-CED-RAT"]["reasons"] == ["one-person"]


@pytest.mark.parametrize("bad", [
    {"ksis": ["KSI-NOT-REAL"]},
    {"stages": ["someday"]},
    {"observe": {"kind": "vibes"}},
    {"observe": {"kind": "detection-feed", "feeds": []}},
    {"measure": ""},
    {"extra": 1},
])
def test_known_bad_methods_fail(tmp_path, bad):
    m = {"key": "k", "ksis": ["KSI-SCR-MON"], "observe": {"kind": "plan-gate"}, "stages": ["deploy"], "measure": "m"}
    m.update(bad)
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"schema": "ksi-methods/2", "methods": [m]}))
    with pytest.raises(SystemExit):
        km.load_methods(p)


def test_an_unsigned_scope_cut_is_not_approved(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/3", "ksis": [
        {"ksi_id": "KSI-SVC-RUD", "status": "Not Applicable", "not_applicable": "t",
         "approval": {"by": "AI-drafted", "on": "2026-11-07"}}]}))
    assert km.load_applicability(p)[0]["approved"] is False


@pytest.mark.parametrize("bad", [
    {"status": "Implemented"},
    {"impractical": {"reasons": [], "why": "w"}},
    {"impractical": {"reasons": ["it is hard"], "why": "w"}},
    {"impractical": {"reasons": ["one-person"]}},
    {"impractical": {"reasons": ["no-budget"], "why": "w"}},
    {"not_applicable": "also a trigger"},
])
def test_a_bad_impractical_entry_fails(tmp_path, bad):
    e = {"ksi_id": "KSI-PIY-RES", "status": "Impractical", "impractical": {"reasons": ["one-person"], "why": "w"}}
    e.update(bad)
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/3", "ksis": [e]}))
    with pytest.raises(SystemExit):
        km.load_applicability(p)


def test_an_unsigned_impractical_entry_is_not_approved_and_reaches_the_policy_as_impractical(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/3", "ksis": [
        {"ksi_id": "KSI-PIY-RES", "status": "Impractical", "impractical": {"reasons": ["one-person"], "why": "w"},
         "approval": {"by": "AI-drafted", "on": "2026-12-04"}}]}))
    entries = km.load_applicability(p)
    assert entries[0]["approved"] is False
    assert km._scope(entries) == {"not_applicable": [], "impractical": entries, "partial": []}


_PARTIAL = {"met": "m", "missing": "x", "reason": "r", "risk": "k", "plan": "p", "by": "2027-01-31"}


@pytest.mark.parametrize("by", ["2027-01-31", "TBD"])
def test_a_partial_entry_reaches_the_policy_as_partial(tmp_path, by):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/3", "ksis": [
        {"ksi_id": "KSI-IAM-APM", "status": "Partially Implemented", "partial": _PARTIAL | {"by": by},
         "approval": {"by": "Sam Aydlette", "on": "2026-12-11"}}]}))
    entries = km.load_applicability(p)
    assert entries[0]["approved"] is True
    assert km._scope(entries) == {"not_applicable": [], "impractical": [], "partial": entries}


@pytest.mark.parametrize("bad", [
    {"partial": None},
    {"partial": {k: v for k, v in _PARTIAL.items() if k != "plan"}},
    {"partial": {k: v for k, v in _PARTIAL.items() if k != "by"}},
    {"partial": _PARTIAL | {"missing": " "}},
    {"partial": {k: v for k, v in _PARTIAL.items() if k != "reason"}},
    {"partial": {k: v for k, v in _PARTIAL.items() if k != "risk"}},
    {"partial": _PARTIAL | {"risk": " "}},
    {"partial": _PARTIAL | {"by": "end of January"}},
    {"partial": _PARTIAL | {"by": "tbd"}},
    {"status": "Not Demonstrated"},
    {"partial": _PARTIAL | {"by": "2027-02-30"}},
    {"partial": _PARTIAL | {"note": "extra"}},
    {"not_applicable": "also a trigger"},
])
def test_a_bad_partial_entry_fails(tmp_path, bad):
    e = {"ksi_id": "KSI-IAM-APM", "status": "Partially Implemented", "partial": _PARTIAL}
    e.update(bad)
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/3", "ksis": [e]}))
    with pytest.raises(SystemExit):
        km.load_applicability(p)


# --- the count: a bad input changes the result --------------------------------------

def test_plan_and_live_of_the_same_rule_make_two_methods():
    assert _status()["ksis"]["KSI-RPL-ABO"]["status"] == "Implemented"


def test_a_live_violation_fails_the_ksi():
    out = _status(runtime_signal=_signal([["versioning_disabled"]]))["ksis"]["KSI-RPL-ABO"]
    assert out["status"] == "Not Demonstrated"
    assert out["failing"] == ["opa:versioning_disabled@live"]


def test_a_live_read_error_earns_no_credit():
    out = _status(runtime_signal=_signal([["resource_read_error"]]))
    k = out["ksis"]["KSI-RPL-ABO"]
    assert (k["status"], k["passing"], k["failing"]) == ("Partially Implemented", 1, [])
    assert k["unjudged"] == ["opa:versioning_disabled@live"]
    assert "KSI-RPL-ABO" in out["short"]


def test_a_stale_runtime_signal_earns_no_live_credit():
    out = _status(runtime_signal=_signal([[]], emitted_hours_ago=30))
    assert out["ksis"]["KSI-RPL-ABO"]["passing"] == 1
    assert "KSI-RPL-ABO" in out["short"]


def test_a_stale_beacon_earns_no_nightly_credit():
    fresh = _status()["ksis"]["KSI-SCR-MIT"]
    stale = _status(beacon={**_inputs()["beacon"], "finished_at": _iso(30)})["ksis"]["KSI-SCR-MIT"]
    assert (fresh["passing"], stale["passing"]) == (2, 1)


def test_a_beacon_dropped_for_a_bad_signature_earns_no_nightly_credit():
    fresh = _status()["ksis"]["KSI-SCR-MIT"]
    dropped = _status(beacon=None)["ksis"]["KSI-SCR-MIT"]
    assert (fresh["passing"], dropped["passing"]) == (2, 1)


def test_a_stale_input_is_a_finding_that_says_why():
    out = _status(beacon={**_inputs()["beacon"], "finished_at": _iso(30)})
    found = [f for f in out["findings"] if f["method"] == "check:grype" and f["stage"] == "nightly"]
    assert [f["kind"] for f in found] == ["not-run"] and "freshness window" in found[0]["why"]


def test_a_failing_feed_fails_its_method():
    feeds = [dict(f, status="stale") if f["feed"] == "grype" else f for f in FEEDS]
    out = _status(vdr={"methodology": {"detection": {"feeds": feeds}}})["ksis"]["KSI-SCR-MIT"]
    assert out["failing"] == ["check:grype@deploy"]


def test_a_missing_feed_is_not_a_method():
    feeds = [f for f in FEEDS if f["feed"] != "checkov"]
    out = _status(vdr={"methodology": {"detection": {"feeds": feeds}}})["ksis"]["KSI-CNA-IBP"]
    assert out["methods"] == [{"method": "check:checkov", "stage": "nightly", "passed": True}]


def test_divergence_fails_the_runtime_method():
    out = _status(runtime_signal=_signal([[]], divergence="diverged"))["ksis"]["KSI-SVC-ACM"]
    assert "check:runtime-divergence@live" in out["failing"]


def test_the_approved_scope_cut_is_not_applicable_and_not_short():
    out = _status()
    assert out["ksis"]["KSI-SVC-RUD"]["status"] == "Not Applicable"
    assert "KSI-SVC-RUD" not in out["short"]


# --- annotations the count depends on ---------------------------------------------------

def test_tagging_rules_declare_the_types_the_config_tags():
    cfg = json.loads((REPO / "infrastructure" / "policy" / "config" / "data.json").read_text())
    gate = cfg.get("gate") or cfg["config"]["gate"]
    rules = {r["id"]: r for r in km.rule_annotations()}
    assert rules["missing_classification_tag"]["resource_types"] == sorted(gate["taggable_types"])
    assert rules["missing_required_tags"]["resource_types"] == sorted(gate["governance_tag_types"])


def test_a_rule_with_ksis_but_no_resource_types_fails_the_annotation_check(tmp_path):
    (tmp_path / "p.rego").write_text("""package policy.x

# METADATA
# custom:
#   id: x
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-SCR-MON]
violations contains v if {
\tsome v in input.nothing
}
""")
    cmd = [sys.executable, str(REPO / "scripts" / "package" / "check-policy-annotations.py"), "--policy-dir", str(tmp_path)]
    bad = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert bad.returncode == 1 and "resource_types" in bad.stderr
    (tmp_path / "p.rego").write_text((tmp_path / "p.rego").read_text().replace(
        "#   ksi_ids: [KSI-SCR-MON]\n", "#   ksi_ids: [KSI-SCR-MON]\n#   resource_types: [aws_s3_bucket]\n"))
    assert subprocess.run(cmd, capture_output=True, text=True, check=False).returncode == 0
