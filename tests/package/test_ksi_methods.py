"""KSI method count: facts (scripts/package/_ksi_methods.py), decision (policies/compliance/ksi.rego)."""

import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
import _frr  # noqa: E402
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
    gaps_only = {k for k, e in scope.items() if e["status"] == "Not Demonstrated"}
    assert not any(scope[k]["approved"] for k in gaps_only)
    assert {k: (e["status"], e["approved"]) for k, e in scope.items() if k not in gaps_only} == {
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
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [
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
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [e]}))
    with pytest.raises(SystemExit):
        km.load_applicability(p)


def test_an_unsigned_impractical_entry_is_not_approved_and_reaches_the_policy_as_impractical(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [
        {"ksi_id": "KSI-PIY-RES", "status": "Impractical", "impractical": {"reasons": ["one-person"], "why": "w"},
         "approval": {"by": "AI-drafted", "on": "2026-12-04"}}]}))
    entries = km.load_applicability(p)
    assert entries[0]["approved"] is False
    assert km._scope(entries) == {"not_applicable": [], "impractical": entries, "partial": []}


_PARTIAL = {"met": "m", "by": "2027-01-31"}
_GAP = {"missing": "x", "until": {"kind": "method", "ref": "check:planned"}, "risk": "k", "plan": "p"}


@pytest.mark.parametrize("by", ["2027-01-31", "TBD"])
def test_a_partial_entry_reaches_the_policy_as_partial(tmp_path, by):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [
        {"ksi_id": "KSI-IAM-APM", "status": "Partially Implemented", "partial": _PARTIAL | {"by": by}, "gaps": [_GAP],
         "approval": {"by": "Sam Aydlette", "on": "2026-12-11"}}]}))
    entries = km.load_applicability(p)
    assert entries[0]["approved"] is True
    assert km._scope(entries) == {"not_applicable": [], "impractical": [], "partial": entries}


@pytest.mark.parametrize("bad", [
    {"partial": None},
    {"gaps": None},
    {"gaps": [{k: v for k, v in _GAP.items() if k != "plan"}]},
    {"partial": {k: v for k, v in _PARTIAL.items() if k != "by"}},
    {"partial": _PARTIAL | {"met": " "}},
    {"partial": _PARTIAL | {"met": "Missing: x"}},
    {"gaps": [_GAP | {"missing": " "}]},
    {"gaps": [{k: v for k, v in _GAP.items() if k != "risk"}]},
    {"gaps": [{k: v for k, v in _GAP.items() if k != "until"}]},
    {"partial": _PARTIAL | {"by": "end of January"}},
    {"partial": _PARTIAL | {"by": "tbd"}},
    {"status": "Not Demonstrated"},
    {"partial": _PARTIAL | {"by": "2027-02-30"}},
    {"partial": _PARTIAL | {"note": "extra"}},
    {"not_applicable": "also a trigger"},
])
def test_a_bad_partial_entry_fails(tmp_path, bad):
    e = {"ksi_id": "KSI-IAM-APM", "status": "Partially Implemented", "partial": _PARTIAL, "gaps": [_GAP]}
    e.update(bad)
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [e]}))
    with pytest.raises(SystemExit):
        km.load_applicability(p)


# --- gaps: a method on the list of what is missing leaves it once it is registered -----

def _ksi_gaps(tmp_path, *refs):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"schema": "ksi-applicability/4", "ksis": [
        {"ksi_id": "KSI-RPL-TRC", "status": "Not Demonstrated",
         "gaps": [{"missing": "m", "until": {"kind": "method", "ref": r}} for r in refs]}]}))
    return p


def _denied(path, methods):
    none = {k: {"check:x": ["deploy", "live"]} for k in km.catalog_ksis()}
    facts = km.gap_facts(_frr.resolver(), path, {**none, "KSI-RPL-TRC": methods})
    return _frr.claims({"records": []}, _frr.resolver(), ksis=facts)


def test_a_planned_method_that_is_now_registered_must_leave_the_list(tmp_path):
    p = _ksi_gaps(tmp_path, "check:restore-test", "check:rebuild-test")
    assert _denied(p, {}) == []
    assert _denied(p, {"check:restore-test": ["nightly"]}) == [
        ("KSI-RPL-TRC", 'says method "check:restore-test" is missing, and it exists now: retire that gap')]


def test_a_ksi_short_of_methods_names_each_one_it_lacks(tmp_path):
    assert _denied(_ksi_gaps(tmp_path, "check:restore-test"), {}) == [
        ("KSI-RPL-TRC", "has 0 automated method(s) and names 1 more to build; Class C needs two")]


def test_the_committed_ksi_gaps_are_supported():
    assert _frr.claims({"records": []}, _frr.resolver(), ksis=km.gap_facts(_frr.resolver())) == []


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


def _user_signal(fired):
    sig = _signal([fired])
    sig["components"][0]["attributes"]["tf_type"] = "aws_iam_user"
    return sig


def test_the_access_key_age_rules_reach_the_key_ksis():
    """The committed rules' annotations, not a fixture: an overdue machine key fails both
    KSIs, an overdue key of the operator's fails only the secret-management one."""
    machine, person = "opa:iam_machine_user_access_key_overdue@live", "opa:iam_user_access_key_overdue@live"

    def failing(fired):
        ksis = _status(runtime_signal=_user_signal(fired))["ksis"]
        return ksis["KSI-SVC-ASM"]["failing"], ksis["KSI-IAM-SNU"]["failing"]

    ok = _status(runtime_signal=_user_signal([]))["ksis"]
    assert {m["method"] + "@" + m["stage"] for m in ok["KSI-SVC-ASM"]["methods"]} >= {machine, person}
    assert machine in {m["method"] + "@" + m["stage"] for m in ok["KSI-IAM-SNU"]["methods"]}
    assert failing([]) == ([], [])
    assert failing(["iam_machine_user_access_key_overdue"]) == ([machine], [machine])
    assert failing(["iam_user_access_key_overdue"]) == ([person], [])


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


def test_a_rule_that_reads_only_the_plan_says_so():
    """Without plan_only it would be credited as a live check it can never fail."""
    found = {}
    for p in km.OPA_POLICY_DIR.glob("*.rego"):
        for block in p.read_text().split("# METADATA")[1:]:
            body = block.split("\n}\n")[0]
            if "ksi_ids:" in body and re.search(r"^\tgate\.is_plan_input$", body, re.M):
                found[re.search(r"#   id: (\S+)", body).group(1)] = True
    assert found
    assert {r["id"] for r in km.rule_annotations() if r["plan_only"]} == set(found)


def test_a_rule_that_reads_only_the_plan_earns_no_live_credit():
    sig = _signal([[]])
    sig["components"][0]["attributes"]["tf_type"] = "aws_kms_key"
    methods = _status(runtime_signal=sig)["ksis"]["KSI-SVC-ASM"]["methods"]
    names = {m["method"] for m in methods if m["stage"] == "live"}
    assert "opa:kms_rotation_disabled" in names and "opa:signing_key_signer_not_pinned" not in names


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


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_the_runtime_emitter_counts_live_rules_as_the_policy_does():
    """divergence.js and ksi.rego must name the same KSIs as checked live by a rule."""
    def signal(rows):
        comps = [{"component_id": f"c{i}", "attributes": {"tf_type": t} if t else {}} for i, (t, *_) in enumerate(rows)]
        vals = [{"policy": {"id": policy}, "result": "fail" if fired else "pass", "component_refs": [f"c{i}"],
                 "violations": [{"id": r, "category": "input", "ksi_ids": ["KSI-MLA-EVC"]} for r in fired]}
                for i, (_, policy, fired) in enumerate(rows)]
        return {"emitted_at": _iso(1), "components": comps, "validations": vals}

    gate = km.GATE_POLICY_ID
    inspect = subprocess.run([km._triage.opa_binary(), "inspect", "-a", str(km.OPA_POLICY_DIR), "--format", "json"],
                             capture_output=True, text=True, check=True).stdout
    script = (f"const d=require({json.dumps(str(REPO / 'infrastructure' / 'lambda' / 'divergence.js'))});"
              "const i=JSON.parse(require('fs').readFileSync(0,'utf8'));"
              "console.log(JSON.stringify(d.computeDivergence(i.deploy,i.validations,d.rulesFromInspect(i.inspect))));")
    ksis = km.catalog_ksis()
    every_type = sorted({t for r in km.rule_annotations() for t in r["resource_types"]} - {"*"})
    counts = []
    for rows in (
        [],
        [("aws_s3_bucket", gate, [])],
        [("aws_kms_key", gate, ["resource_read_error"])],             # unread: its rules checked nothing
        [("aws_kms_key", gate, []), ("aws_kms_key", gate, ["resource_read_error"])],
        [("aws_kms_key", gate, ["kms_rotation_disabled"]), ("aws_kms_key", gate, ["resource_read_error"])],
        [("aws_s3_bucket", gate, ["config_error"])],
        [("aws_s3_bucket", gate, []), ("aws_kms_key", gate, ["input_error"])],
        [("aws_s3_bucket", "secret.rotation.sc-12", [])],             # not the policy gate
        [(None, gate, [])],                                           # a component with no Terraform type
        [("aws_cloudfront_distribution", gate, []), ("aws_iam_role", gate, []), ("aws_cloudtrail", gate, [])],
        [(t, gate, []) for t in every_type],
    ):
        sig = signal(rows)
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, input=json.dumps({
            "deploy": {"components": sig["components"], "ksis": [{"id": k, "status": "pass"} for k in ksis]},
            "validations": sig["validations"], "inspect": json.loads(inspect)}))
        div = json.loads(out.stdout)
        methods = _status(runtime_signal=sig)["ksis"]
        by_policy = {k for k, v in methods.items()
                     if any(m["stage"] == "live" and m["method"].startswith("opa:")
                            and f"{m['method']}@live" not in v["unjudged"] for m in v["methods"])}
        assert set(ksis) - set(div["ksis_without_live_check"]) == by_policy
        assert (div["ksis_compared"], div["ksis_total"]) == (len(by_policy), len(ksis))
        counts.append(len(by_policy))
    assert counts[0] == counts[7] == counts[8] == 0 < counts[1] < counts[9] < len(ksis)
    assert counts[2] == counts[3] < counts[4]                         # only a violation shows an unread type was checked
