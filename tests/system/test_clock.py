"""Deadlines and history (REQ-DLN-1..3, REQ-PAI-2, REQ-SRC-1; T14, T34-T36).

A deadline counts from the clock start, which is the first evaluation unless a
verified mitigation changed the evaluation. First detection and first
evaluation carry across builds. No disposition pauses the clock. The maximum
period counts from the first evaluation and never resets.
"""
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vdr", REPO / "scripts" / "package" / "build-vdr-report.py")
vdr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vdr)
_cspec = importlib.util.spec_from_file_location("collector", REPO / "scripts" / "system" / "collect-findings.py")
collector = importlib.util.module_from_spec(_cspec)
_cspec.loader.exec_module(collector)
CFG, _ = vdr.load_pain_config()
NOW = datetime(2026, 11, 3, 12, 0, tzinfo=timezone.utc)
N3_VEC = "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N"


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).isoformat()


def build(findings, ledger=None, suppressions=()):
    report, blocking = vdr.build_report(list(findings), list(suppressions), set(), ledger or {},
                                        config=CFG, now=NOW)
    return report


def finding(**kw):
    base = {"tracking_id": "t1", "source": "grype", "cve": "CVE-0000-0100", "resource": "pkg:npm/a@1",
            "severity": "HIGH", "cvss_vector": N3_VEC}
    base.update(kw)
    return base


def entry(first_detected, first_evaluated=None, clock_start=None, pain=None, history=None):
    e = {"first_detected": first_detected}
    if first_evaluated:
        e["first_evaluated"] = first_evaluated
    if clock_start:
        e["clock_start"] = clock_start
    if pain:
        e["pain"] = pain
        e["historical_pain"] = pain
    if history is not None:
        e["rating_history"] = history
    return e


# --- ledger ----------------------------------------------------------------------

def test_ledger_reads_findings_and_risk_accepted(tmp_path):
    prev = {"findings": [{"tracking_id": "a", "first_detected": iso(10), "first_evaluated": iso(9)}],
            "risk_accepted": [{"tracking_id": "b", "first_detected": iso(30)}]}
    p = tmp_path / "prev.json"
    p.write_text(json.dumps(prev))
    ledger = vdr.ingest_previous_ledger(str(p))
    assert ledger["a"]["first_evaluated"] == iso(9)
    assert ledger["b"]["first_detected"] == iso(30)
    # A record from before first_evaluated was published: evaluated at detection.
    assert ledger["b"]["first_evaluated"] == iso(30)


# --- REQ-DLN-1 ----------------------------------------------------------------------

def test_first_evaluation_carries_and_is_not_now():
    f = build([finding()], ledger={"t1": entry(iso(20), iso(19))})["findings"][0]
    assert f["first_detected"] == iso(20)
    assert f["first_evaluated"] == iso(19)
    assert f["completed_evaluation"] == NOW.isoformat()


def test_deadline_counts_from_first_evaluation():
    f = build([finding()], ledger={"t1": entry(iso(20), iso(19))})["findings"][0]
    days = f["remediation_sla_days"]
    assert f["remediation_due_at"] == (datetime.fromisoformat(iso(19)) + timedelta(days=days)).isoformat()


def test_t35_evaluation_change_without_mitigation_keeps_the_clock_start():
    led = {"t1": entry(iso(40), iso(40), pain="N2")}
    f = build([finding()], ledger=led)["findings"][0]
    assert f["clock_start"] == iso(40)
    assert f["remediation_due_at"] == (datetime.fromisoformat(iso(40)) + timedelta(days=f["remediation_sla_days"])).isoformat()


def test_t34_verified_mitigation_starts_a_new_clock():
    d = iso(3)
    led = {"t1": entry(iso(40), iso(40), pain="N4")}
    f = build([finding(verified_mitigation_at=d)], ledger=led)["findings"][0]
    assert f["clock_start"] == d and f["first_evaluated"] == iso(40)


def test_no_disposition_pauses_the_clock():
    reg = {"CVE-0000-0100": {"disposition": "operational-requirement", "decision_id": "DEC-001"}}
    f = {**finding(), "tracking_id": "grype-CVE-0000-0100-pkg:npm/a@1", "tool_id": "CVE-0000-0100"}
    report, _ = vdr.build_report([f], [], set(), {f["tracking_id"]: entry(iso(400), iso(400))}, config=CFG,
                                 now=NOW, disposition_register=reg)
    r = report["findings"][0]
    assert r["current_disposition"] == "operational-requirement"
    assert r["remediation_due_at"] is not None and r["is_overdue"] is True and r["is_blocking"] is False


# --- REQ-DLN-2 ----------------------------------------------------------------------

# Local, high privileges: not likely exploitable; base score 6.7 (Medium), so it has a deadline.
NLEV_VEC = "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"


def _sla_of(**kw):
    return build([finding(**kw)])["findings"][0]["remediation_sla_days"]


def test_likely_overdue_before_the_deadline():
    sla = _sla_of(cvss_vector=NLEV_VEC)
    margin = min(CFG["likely_overdue_margin_days"], sla / 2)
    started = int(sla - margin) + 1  # inside the margin, not yet due
    f = build([finding(cvss_vector=NLEV_VEC)], ledger={"t1": entry(iso(started), iso(started))})["findings"][0]
    assert f["is_overdue"] is False and f["will_be_overdue"] is True


def test_not_likely_overdue_with_time_left():
    f = build([finding(cvss_vector=NLEV_VEC)], ledger={"t1": entry(iso(0), iso(0))})["findings"][0]
    assert f["remediation_sla_days"] > 2 * CFG["likely_overdue_margin_days"]
    assert f["will_be_overdue"] is False


def test_margin_is_governed_with_a_rationale():
    assert isinstance(CFG["likely_overdue_margin_days"], int) and CFG["likely_overdue_margin_days"] >= 1
    assert CFG["likely_overdue_margin_rationale"].strip()


# --- REQ-DLN-3: maximum period (VER-TFR-MAV) ---------------------------------------------

def test_t14_past_maximum_period_is_reported_accepted_with_unrecorded_explanation():
    f = build([finding()], ledger={"t1": entry(iso(200), iso(200))})["findings"][0]
    assert f["accepted"] is True
    assert f["accepted_at"] == (datetime.fromisoformat(iso(200)) + timedelta(days=192)).isoformat()
    assert f["acceptance_explanation"] == "not recorded"


def test_t36_mitigations_never_reset_the_maximum_period():
    led = {"t1": entry(iso(200), iso(200), clock_start=iso(10))}
    f = build([finding(verified_mitigation_at=iso(10))], ledger=led)["findings"][0]
    assert f["clock_start"] == iso(10) and f["accepted"] is True


def test_within_maximum_period_not_accepted():
    f = build([finding()], ledger={"t1": entry(iso(10), iso(10))})["findings"][0]
    assert f["accepted"] is False and f["accepted_at"] is None


def test_maximum_period_comes_from_the_rules():
    assert vdr._rules.max_accepted_days() == 192


# --- VER-TFR-EVU: evaluated within the rule's days of detection -----------------------------

def test_evaluation_within_the_limit_is_on_time():
    f = build([finding()], ledger={"t1": entry(iso(5), iso(0))})["findings"][0]
    assert f["evaluation_days"] == 5 and f["evaluated_late"] is False and f["evaluation_explanation"] is None


def test_evaluation_past_the_limit_is_reported_late():
    f = build([finding()], ledger={"t1": entry(iso(6), iso(0))})["findings"][0]
    assert f["evaluation_days"] == 6 and f["evaluated_late"] is True
    assert "VER-TFR-EVU" in f["evaluation_explanation"]


def test_a_finding_first_evaluated_this_build_counts_from_its_detection():
    f = build([finding(detected_at=iso(8))])["findings"][0]
    assert f["evaluation_days"] == 8 and f["evaluated_late"] is True


def test_risk_accepted_record_reports_its_evaluation_time():
    s = {"tracking_id": "CKV_AWS_68", "source": "checkov-suppression", "tool_id": "CKV_AWS_68",
         "resource": ".checkov.yaml", "pain": "N2", "is_kev": False}
    r = build([], ledger={"CKV_AWS_68": entry(iso(90), iso(80))}, suppressions=[s])["risk_accepted"][0]
    assert r["evaluation_days"] == 10 and r["evaluated_late"] is True


def test_evaluation_limit_comes_from_the_rules(monkeypatch):
    assert vdr._rules.evaluation_days() == 5
    monkeypatch.setattr(vdr._rules, "evaluation_days", lambda *a, **k: 10)
    f = build([finding()], ledger={"t1": entry(iso(6), iso(0))})["findings"][0]
    assert f["evaluated_late"] is False


# --- REQ-PAI-2: rating history ---------------------------------------------------------------

def test_rating_change_is_appended_with_time_and_reason():
    led = {"t1": entry(iso(5), iso(5), pain="N5", history=[{"at": iso(5), "pain": "N5", "reason": "first evaluation"}])}
    f = build([finding(cvss_vector=NLEV_VEC)], ledger=led)["findings"][0]
    assert f["historical_pain"] == "N5"
    assert f["current_pain"] < "N5"
    last = f["rating_history"][-1]
    assert last["at"] == NOW.isoformat() and last["pain"] == f["current_pain"] and last["reason"]
    assert f["completed_reductions"] and f["completed_reductions"][-1]["from"] == "N5"


def test_new_finding_starts_its_history():
    f = build([finding()])["findings"][0]
    assert f["historical_pain"] == f["current_pain"]
    assert f["rating_history"] == [{"at": NOW.isoformat(), "pain": f["current_pain"], "lev": f["likely_exploitable"],
                                   "irv": f["internet_reachable"], "reason": "first evaluation"}]


# --- REQ-SRC-1: the source's detection time ---------------------------------------------------

def test_source_detection_time_is_kept():
    f = build([finding(detected_at=iso(15))])["findings"][0]
    assert f["first_detected"] == iso(15)


def test_dependabot_created_at_is_the_detection_time(tmp_path):
    p = tmp_path / "d.json"
    p.write_text(json.dumps([{"number": 1, "state": "open", "created_at": "2026-10-01T00:00:00Z",
                              "security_advisory": {"ghsa_id": "GHSA-x", "cve_id": "CVE-0000-0101", "severity": "high"},
                              "dependency": {"package": {"ecosystem": "npm", "name": "a"}}}]))
    assert collector.ingest_dependabot(str(p))[0]["detected_at"] == "2026-10-01T00:00:00Z"


def test_risk_accepted_record_keeps_its_dates():
    s = {"tracking_id": "CKV_AWS_68", "source": "checkov-suppression", "tool_id": "CKV_AWS_68",
         "resource": ".checkov.yaml", "pain": "N2", "is_kev": False}
    r = build([], ledger={"CKV_AWS_68": entry(iso(90), iso(90))}, suppressions=[s])["risk_accepted"][0]
    assert r["first_detected"] == iso(90) and r["first_evaluated"] == iso(90)


def test_suppression_detection_time_comes_from_its_decision_record(tmp_path):
    reg = json.loads((REPO / "data" / "system" / "decisions.json").read_text())
    dec_id = vdr.RISK_ACCEPTED_BY_CHECK_ID["CKV_AWS_68"]
    next(r for r in reg["decisions"] if r["id"] == dec_id)["original_detection_date"] = "2026-05-01"
    rec = tmp_path / "decisions.json"
    rec.write_text(json.dumps(reg))
    vdr.use_decisions(rec)
    try:
        sup = {s["tool_id"]: s for s in vdr.ingest_suppressions(str(REPO / ".checkov.yaml"))}
    finally:
        vdr.use_decisions(REPO / "data" / "system" / "decisions.json")
    assert sup["CKV_AWS_68"]["detected_at"] == "2026-05-01T00:00:00+00:00"


def test_identical_scanner_results_collapse_with_a_count():
    a = {"tracking_id": "x", "source": "checkov", "tool_id": "C", "resource": "r"}
    out = collector.dedupe_findings([dict(a), dict(a), {**a, "tracking_id": "y"}])
    assert [f["tracking_id"] for f in out] == ["x", "y"] and out[0]["occurrences"] == 2


# --- VDR-TFR-KEV: CISA's due date ------------------------------------------------------------

def _kev(tmp_path, due):
    p = tmp_path / "kev.json"
    p.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-0000-0100", "dueDate": due}]}))
    return vdr.ingest_kev(str(p))


def test_kev_catalog_keeps_cisa_due_dates(tmp_path):
    assert _kev(tmp_path, "2026-11-05") == {"CVE-0000-0100": "2026-11-05"}


def test_a_malformed_kev_due_date_stops_the_build(tmp_path):
    with pytest.raises(SystemExit, match="dueDate"):
        _kev(tmp_path, "11/05/2026")


def kev_build(kev, **kw):
    report, _ = vdr.build_report([finding(**kw)], [], kev, {}, config=CFG, now=NOW)
    return report["findings"][0]


def test_cisa_due_date_earlier_than_the_timeframe_is_the_deadline():
    timeframe = kev_build({"CVE-0000-0100": None})["remediation_due_at"]
    f = kev_build({"CVE-0000-0100": "2026-11-04"})
    assert f["kev_due_date"] == "2026-11-04"
    assert f["remediation_due_at"] == "2026-11-05T00:00:00+00:00" < timeframe
    assert "CISA due date 2026-11-04" in f["block_reason"]


def test_timeframe_earlier_than_the_cisa_due_date_is_the_deadline():
    later = kev_build({"CVE-0000-0100": "2027-12-31"})
    assert later["remediation_due_at"] == kev_build({"CVE-0000-0100": None})["remediation_due_at"]
    assert later["remediation_due_at"] < "2027-12-31"


def test_a_fully_mitigated_kev_still_has_its_cisa_due_date():
    f = kev_build({"CVE-0000-0100": "2026-11-01"}, fully_mitigated=True)
    assert f["remediation_due_at"] == "2026-11-02T00:00:00+00:00" and f["is_overdue"] is True


# --- VER-EVA-GRV: one CVE across resources is one group with one deadline ---------------------

def test_findings_of_one_cve_share_the_earliest_deadline():
    a = finding(tracking_id="a", resource="pkg:npm/a@1")
    b = finding(tracking_id="b", resource="pkg:npm/b@1")
    rep = build([a, b], ledger={"a": entry(iso(10), iso(10)), "b": entry(iso(1), iso(1))})
    fa, fb = rep["findings"]
    assert fa["group"] == fb["group"] == "CVE-0000-0100"
    assert fb["remediation_due_at"] == fa["remediation_due_at"]
    assert fb["group_deadline"] is True and fa["group_deadline"] is False


def test_different_cves_keep_their_own_deadlines():
    a = finding(tracking_id="a")
    b = finding(tracking_id="b", cve="CVE-0000-0101")
    rep = build([a, b], ledger={"a": entry(iso(10), iso(10)), "b": entry(iso(1), iso(1))})
    fa, fb = rep["findings"]
    assert fb["remediation_due_at"] > fa["remediation_due_at"] and fb["group_deadline"] is False


# --- VER-EVA-EFA: the eight evaluation factors -----------------------------------------------

EFA = {"criticality", "reachability", "exploitability", "detectability", "prevalence", "privilege",
       "proximate", "known_threats"}


def test_every_finding_reports_the_eight_factors_with_their_source():
    rep = build([finding(tracking_id="a"), finding(tracking_id="b", cve=None, cvss_vector=None, severity="LOW")])
    for f in rep["findings"]:
        assert set(f["evaluation_factors"]) == EFA
        assert all(v.get("source") for v in f["evaluation_factors"].values())


def _factors(**kw):
    base = {"tracking_id": "x", "cve": "CVE-1", "resource": "r1", "component_id": "c1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", "source": "grype",
            "irv_basis": "inventory", "internet_reachable": True, "likely_exploitable": False,
            "lev_basis": "prediction", "is_kev": False}
    return {**base, **kw}


def run_factors(findings, failsafe=False):
    vdr.evaluation_factors(findings, {f["tracking_id"]: ({"data_sensitivity": "public"}, failsafe)
                                      for f in findings})
    return [f["evaluation_factors"] for f in findings]


def test_detectability_follows_outside_in_observation_then_attack_vector():
    zap, net, local, none = run_factors([
        _factors(tracking_id="z", source="zap"), _factors(tracking_id="n"),
        _factors(tracking_id="l", cvss_vector="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"),
        _factors(tracking_id="u", cvss_vector=None)])
    assert [x["detectability"]["value"] for x in (zap, net, local, none)] == \
        ["observed from outside", "network", "local", "unknown"]


def test_prevalence_counts_the_resources_sharing_a_cve():
    a, b, c = run_factors([_factors(tracking_id="a"), _factors(tracking_id="b", resource="r2"),
                           _factors(tracking_id="c", cve="CVE-2", resource="r3", component_id="c3")])
    assert (a["prevalence"]["value"], b["prevalence"]["value"], c["prevalence"]["value"]) == (2, 2, 1)


def test_proximate_lists_the_other_findings_on_the_component():
    a, b, c = run_factors([_factors(tracking_id="a"), _factors(tracking_id="b", cve="CVE-2"),
                           _factors(tracking_id="c", component_id="c9")])
    assert (a["proximate"]["value"], b["proximate"]["value"], c["proximate"]["value"]) == (["b"], ["a"], [])


def test_privilege_and_known_threats_follow_their_inputs():
    plain, kev = run_factors([_factors(tracking_id="p"), _factors(tracking_id="k", is_kev=True)])
    assert plain["privilege"]["value"] == {"required": "low", "scope_changed": True}
    assert (plain["known_threats"]["value"], kev["known_threats"]["value"]) == (False, True)


def test_an_unresolved_asset_says_its_criticality_is_the_fail_safe():
    (x,) = run_factors([_factors()], failsafe=True)
    assert x["criticality"]["source"].startswith("fail-safe")
