"""The trust center is derived from this build's artifacts and registers, never typed.

Pure-function tests over synthetic inputs. Account numbers use the AWS
documentation example (this repo is public).
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
import freshness_registers

REPO = Path(__file__).resolve().parents[2]
_ti_spec = importlib.util.spec_from_file_location("tc_inputs", REPO / "scripts" / "package" / "build-trust-center-inputs.py")
TC_INPUTS = importlib.util.module_from_spec(_ti_spec)
_ti_spec.loader.exec_module(TC_INPUTS)
spec = importlib.util.spec_from_file_location("btc", REPO / "scripts" / "trust" / "build-trust-center.py")
assert spec and spec.loader
btc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(btc)
with tempfile.TemporaryDirectory() as _d:
    btc.use_freshness(freshness_registers.write_manifest(Path(_d) / "package-manifest.json"))

NOW = datetime(2026, 9, 29, 12, 0, tzinfo=timezone.utc)
SIG = "sig-1"


def dec(did: str, status: str, disposition: str, planned: str | None = None, *, checks=(), vulns=(),
        **decision: str) -> dict:
    """A data/system/decisions.json record. The builder is handed records the loader
    has not validated, so a record without decision fields still reads as gaps."""
    rec = {"id": did, "title": f"{did} title", "justification": f"{did} rationale", "status": status,
           "disposition": disposition,
           "applies_to": {"check_ids": list(checks), "vuln_ids": list(vulns), "resources": []}, **decision}
    if planned:
        rec["planned_completion"] = planned
    return rec


def inputs(**overrides):
    inp = {
        "signal": {"signal_id": SIG, "fedramp_id": "FID", "system_id": "sys", "categorization": {"impact_level": "moderate"},
                   "emitted_at": "2026-09-29T11:00:00Z", "components": [{}, {}],
                   "ksis": [{"id": "KSI-A", "status": "pass"}, {"id": "KSI-B", "status": "fail"}]},
        "vdr": {"summary": {"dispositioned_findings": 9}, "findings": [
            {"tracking_id": "f-block", "title": "blocking", "is_blocking": True, "final_disposition": "open"},
            {"tracking_id": "f-open", "title": "open", "is_blocking": False, "final_disposition": "open", "component_id": "aws::function::app"},
            {"tracking_id": "f-done", "title": "done", "is_blocking": False, "final_disposition": "false-positive"},
        ]},
        "decisions": [
            dec("DEC-001", "in-force", "risk-accepted", "2026-09-01"),  # overdue
            dec("DEC-002", "in-force", "operational-requirement", "TBD (pending procurement)"),  # not a date
            dec("DEC-003", "closed", "remediated", "2026-01-01"),  # closed: neither overdue nor a decision
            dec("DEC-034", "in-force", "false-positive", vulns=["CVE-1"],
                decided_by="Operator", decided_on="2026-08-24", review_by="2027-08-24"),
        ],
        "reconcile": {"result": "pass", "ksi_signal_id": SIG, "generated_at": "2026-09-29T11:30:00Z",
                      "invariants": [{"id": "a", "status": "held"}, {"id": "b", "status": "deferred"}]},
        "boundary_map": {"ksi_signal_id": SIG, "health": {"unclassified": 0, "untagged": 1},
                         "trust_root_changes": [{"address": "aws_iam_group_policy.ops", "actions": ["create"], "component": None}],
                         "unclassified": [],
                         "nodes": [{"id": "aws::iam_role::x", "name": "x", "kind": "collected", "flags": ["untagged"]},
                                   {"id": "declared:vendor", "name": "Vendor API", "kind": "not_inventoried", "flags": []}]},
        "trust_root_plan": {"status": "changes_pending", "planned_at": "2026-09-29T11:00:00Z",
                            "changes": [{"address": "aws_iam_group_policy.ops", "actions": ["create"]}]},
        "runtime": {"emitted_at": "2026-09-29T10:00:00Z", "divergence": {
            "status": "diverged", "ksis_compared": 2, "ksis_total": 2, "ksis_without_live_check": [], "regressions": [{"ksi_id": "KSI-A"}], "unassessed": [{"ksi_id": "KSI-B"}]}},
        "vdr_status": {"result": "success", "finished_at": "2026-09-29T00:00:00Z"},
        "previous": None,
        "exceptions": [{"resource": "page.html", "rule_id": "a11y_error", "justification": "decorative", "expiry": "2026-10-10", "ticket": "DEC-033"},
                       {"resource": "other.html", "rule_id": "a11y_error", "justification": "later", "expiry": "2027-06-01", "ticket": "DEC-033"}],
        "policy_config": {"gate": {"tls": {"minimum": "TLSv1.2_2021"}, "required_tags": ["Owner"]}},
        "rules": [{"path": "policy.terraform.s3.violations", "title": "Versioning", "custom": {"id": "versioning_disabled", "severity": "MEDIUM", "ksi_ids": ["KSI-RPL-ABO"]}}],
        "scn_register": [
            {"scn_id": "SCN-1", "status": "post-implementation verification COMPLETE 2026-06-01", "approver_name": "Operator",
             "date_initiated": "2026-05-01", "scn_type": "adaptive", "short_description": "done", "categorization_rationale": "why"},
            {"scn_id": "SCN-2", "status": "Step 1 implemented; verification pending", "approver_name": "Operator",
             "date_initiated": "2026-09-01", "scn_type": "adaptive", "short_description": "in flight", "categorization_rationale": "why"},
        ],
        "checkov_skips": ["CKV_AWS_144"],
        "sdr": {"ksi_signal_id": SIG, "status_summary": {
            "rules": {"rules": 2, "by_status": {"Implemented": 1, "Not Demonstrated": 1}, "awaiting_approval": 0},
            "ksis": {"total": 2, "by_status": {"Implemented": 1, "Not Demonstrated": 1}, "short_of_two_methods": ["KSI-B"]}}},
        "apps": [{"id": "web", "component": "Web", "owner_role": "role:web-owner"}],
        "shared_owner_role": "role:platform-owner",
        "offering": {"services": [{"name": "Web", "description": "the site"}]},
        "classification": {"groups": [{"key": "g-web", "zone": "system", "app": "web", "label": "Web serving"},
                                      {"key": "g-shared", "zone": "system", "label": "Shared keys"},
                                      {"key": "g-ext", "zone": "external"}]},
        "ksi_catalog": {"KSI": {"F": {"indicators": [
            {"id": "KSI-A", "name": "Doing A", "statement": "A is persistently reviewed."},
            {"id": "KSI-B", "name": "Doing B", "statement": "B is documented."}]}}},
        "framing": json.loads((REPO / "data" / "trust-center-framing.json").read_text()),
        "rule_ids": btc.frr_ids(btc._rules.load_rules()[0]),
        "sources": TC_INPUTS.SOURCES,
        "gate_checks": TC_INPUTS.gate_checks(),
    }
    inp.update(overrides)
    return inp


REAL_KSIS = set(btc.build_ksi_catalog(json.loads((REPO / "infrastructure" / "schemas" / "ksi-catalog.json").read_text())))


def build(**overrides):
    inp = inputs(**overrides)
    # The fixture's KSI catalog is two KSIs; the framing register names real ones.
    inp.setdefault("ksi_catalog", {})
    inp["ksi_catalog"] = {"KSI": {**inp["ksi_catalog"].get("KSI", {}), "REAL": {"indicators": [
        {"id": k, "name": k, "statement": ""} for k in sorted(REAL_KSIS)]}}}
    return btc.build(inp, "c0ffee", NOW)


def kinds(doc):
    return [(d["kind"], d["id"]) for d in doc["decisions_pending"]]


def picture(doc):
    return {p["id"]: p["status"] for p in doc["picture"]}


def test_artifacts_bound_to_another_inventory_fail_closed():
    with pytest.raises(SystemExit):
        build(reconcile={**inputs()["reconcile"], "ksi_signal_id": "other"})
    with pytest.raises(SystemExit):
        build(boundary_map={**inputs()["boundary_map"], "ksi_signal_id": "other"})


def test_picture_reports_what_was_observed_and_says_when_nothing_was():
    p = picture(build())
    assert p["reconciliation"] == "attention"  # an invariant was deferred
    assert p["trust_root"] == "attention" and p["runtime"] == "attention" and p["boundary"] == "attention"
    assert p["vulnerability_scan"] == "ok"
    assert p["github_settings"] == p["dnssec"] == p["sns_subscription"] == "not_observed"
    p = picture(build(runtime=None, vdr_status=None, trust_root_plan=None))
    assert p["runtime"] == p["vulnerability_scan"] == p["trust_root"] == "not_observed"


def test_a_superseded_trust_root_plan_is_not_observed_and_not_a_decision():
    # The operator applied the trust root while the run waited at the approval
    # gate: the plan's changes are no longer known to be pending (2026-10-05).
    doc = build(trust_root_plan={"status": "superseded", "planned_at": "2026-09-29T11:00:00Z", "changes": [],
                                 "changes_at_plan": [{"address": "aws_iam_group_policy.ops", "actions": ["create"]}]},
                boundary_map={**inputs()["boundary_map"], "trust_root_changes": []})
    tr = next(c for c in doc["picture"] if c["id"] == "trust_root")
    assert tr["status"] == "not_observed" and "re-checks" in tr["detail"]
    assert not any(kind == "trust_root_change" for kind, _ in kinds(doc))


def test_stale_runtime_signal_is_attention_and_a_decision():
    doc = build(runtime={"emitted_at": "2026-09-27T00:00:00Z", "divergence": {"status": "converged"}})
    assert picture(doc)["runtime"] == "attention"
    assert ("runtime_stale", "runtime-stale") in kinds(doc)


def test_the_queue_holds_only_what_precedent_cannot_settle():
    k = kinds(build())
    assert ("vdr_blocking", "f-block") in k and ("vdr_undispositioned", "f-open") in k
    assert not any(i == "f-done" for _, i in k)
    assert ("decision_overdue", "DEC-001") in k
    assert not any(i in ("DEC-002", "DEC-003") for _, i in k)  # free-text dates and closed items are not overdue
    assert ("exception_expiring", "a11y_error:page.html") in k
    assert ("exception_expiring", "a11y_error:other.html") not in k
    assert ("runtime_diverged", "KSI-A") in k and ("runtime_unassessed", "runtime-unassessed") in k
    assert ("trust_root_change", "aws_iam_group_policy.ops") in k
    assert ("boundary_untagged", "aws::iam_role::x") in k and ("boundary_not_inventoried", "declared:vendor") in k
    assert ("scn_unverified", "SCN-2") in k and ("scn_unverified", "SCN-1") not in k
    assert all(d["why_yours"] for d in build()["decisions_pending"])


@pytest.mark.parametrize("status, verified", [
    ("Closed 2026-12-04, verified: VDR unchanged; verify-published PASS", True),
    ("Implemented and verified 2026-09-28", True),
    ("Open", False),
    ("Closed 2026-12-04, not verified: the deploy failed", False),
    ("Step 1 done; closed 2026-12-04, verified later", False),
])
def test_an_scn_is_verified_only_when_its_status_says_so(status, verified):
    """The register's wording, "Closed <date>, verified", counts; an open or
    unverified record stays in the decision queue."""
    assert bool(btc.SCN_VERIFIED.search(status)) is verified


def test_missing_decision_fields_are_gaps_never_guesses():
    doc = build()
    rec = next(e for e in doc["decision_log"] if e["id"] == "DEC-001")
    assert rec["decided_by"] is None and rec["decided_on"] is None
    assert set(rec["gaps"]) == {"decided_by", "decided_on", "review_by"}
    cve = next(e for e in doc["decision_log"] if e["id"] == "DEC-034")
    assert cve["kind"] == "decision" and cve["applies_to"] == ["CVE-1"]
    assert cve["decided_by"] == "Operator" and cve["gaps"] == []
    assert not any(e["id"] == "DEC-003" for e in doc["decision_log"])  # closed: history, not a decision in force
    exc = next(e for e in doc["decision_log"] if e["kind"] == "policy_exception")
    assert exc["review_by"] == "2026-10-10" and "review_by" not in exc["gaps"]
    scn = next(e for e in doc["decision_log"] if e["id"] == "SCN-1")
    assert scn["gaps"] == [] and scn["verified"] is True  # an SCN is not reviewed on a cadence
    assert doc["decision_log_gaps"]["decided_by"] == 4  # two in-force records without fields, two exceptions
    assert ("decision_records_incomplete", "decision-record-gaps") in kinds(doc)


def test_escalation_history_keeps_one_entry_per_day():
    prev = {"escalation_rate": {"history": [{"date": "2026-09-28", "resolved_by_precedent": 5, "escalated": 1},
                                            {"date": "2026-09-29", "resolved_by_precedent": 0, "escalated": 0}]}}
    rate = build(previous=prev)["escalation_rate"]
    assert [h["date"] for h in rate["history"]] == ["2026-09-28", "2026-09-29"]
    assert rate["history"][-1]["resolved_by_precedent"] == rate["resolved_by_precedent"]


def test_escalation_rate_counts_one_population():
    # Settled: the dispositioned finding (f-done) and the exception not near
    # expiry. Escalated: only the queue items precedent failed to settle (the
    # blocking and undispositioned findings, the overdue POA&M item, the
    # expiring exception), not the trust-root change, runtime or boundary items.
    rate = build()["escalation_rate"]
    assert rate["resolved_by_precedent"] == 2
    assert rate["escalated"] == 4
    assert rate["rate"] == round(4 / 6, 3)


def test_catalog_and_posture_come_from_their_sources():
    doc = build()
    cat = doc["policy_catalog"]
    assert cat["immutable"]["rules"][0]["id"] == "versioning_disabled"
    assert {r["name"]: r["entries"] for r in cat["precedent"]["registers"]}["Checkov suppressions"] == 1
    assert any(t["value"] == "TLSv1.2_2021" for t in cat["thresholds"]["items"])
    assert doc["posture"]["ksis"]["by_status"] == {"Implemented": 1, "Not Demonstrated": 1}
    assert doc["posture"]["rules"]["by_status"] == {"Implemented": 1, "Not Demonstrated": 1}


def test_posture_needs_this_builds_sdr():
    with pytest.raises(SystemExit, match="status_summary"):
        build(sdr=None)
    with pytest.raises(SystemExit, match="another inventory"):
        build(sdr={**inputs()["sdr"], "ksi_signal_id": "other"})


def test_redaction_fails_closed():
    with pytest.raises(SystemExit):
        btc.check_redaction(json.dumps({"x": "arn:aws:iam::123456789012:role/r"}))
    with pytest.raises(SystemExit):
        btc.check_redaction(json.dumps({"x": "someone@example.com"}))
    btc.check_redaction(json.dumps(build()))


def test_malformed_history_from_the_live_site_is_dropped():
    prev = {"escalation_rate": {"history": [{"date": "2026-09-27", "resolved_by_precedent": 1, "escalated": 0, "note": "x"},
                                            {"date": "<script>", "resolved_by_precedent": 1, "escalated": 0},
                                            {"date": "2026-09-26", "resolved_by_precedent": "1", "escalated": 0},
                                            "junk"]}}
    history = build(previous=prev)["escalation_rate"]["history"]
    assert history[0] == {"date": "2026-09-27", "resolved_by_precedent": 1, "escalated": 0}
    assert [h["date"] for h in history] == ["2026-09-27", "2026-09-29"]


def test_hand_applied_settings_are_reported_as_observed():
    manual = {"checked_at": "2026-09-29T11:00:00+00:00", "checks": [
        {"id": "github_settings", "status": "ok", "detail": "fine"},
        {"id": "sns_subscription", "status": "attention", "detail": "No confirmed subscription."},
    ]}
    doc = build(manual_settings=manual)
    p = picture(doc)
    assert p["github_settings"] == "ok" and p["sns_subscription"] == "attention"
    assert p["dnssec"] == "not_observed"  # a check that did not run is never assumed ok
    assert ("manual_setting", "sns_subscription") in kinds(doc)
    assert ("manual_setting", "github_settings") not in kinds(doc)


def test_decision_records_fill_the_log_and_due_reviews_are_queued():
    decisions = [
        dec("DEC-010", "in-force", "risk-accepted", checks=["CKV_AWS_117"],
            decided_by="Operator", decided_on="2025-09-01", review_by="2026-09-01", former_id="POAM-010"),  # past review
        dec("DEC-011", "in-force", "false-positive", vulns=["CVE-1"],
            decided_by="Operator", decided_on="2026-06-01", review_by="2027-06-01"),
    ]
    doc = build(decisions=decisions)
    entries = {e["id"]: e for e in doc["decision_log"]}
    assert entries["DEC-011"]["decided_by"] == "Operator" and entries["DEC-011"]["gaps"] == []
    assert entries["DEC-010"]["former_id"] == "POAM-010" and entries["DEC-010"]["applies_to"] == ["CKV_AWS_117"]
    assert ("decision_review_due", "DEC-010") in kinds(doc)
    assert ("decision_review_due", "DEC-011") not in kinds(doc)


def test_live_queue_carries_its_inputs():
    live = build()["live_queue"]
    assert live["exception_warning_days"] == 30
    assert live["decision_due"] == [{"id": "DEC-001", "title": "DEC-001 title", "due": "2026-09-01"}]
    assert "decision_review_due" in live["why_yours"] and "vulnerability_evidence_stale" in live["why_yours"]


def test_independent_corroboration_is_reported_and_its_findings_queued():
    assert picture(build())["corroboration"] == "not_observed"
    clean = {"checked_at": "2026-09-25T12:00:00+00:00", "summary": {"in_scope": 3, "agree": 3}, "tap_only": []}
    assert picture(build(corroboration=clean))["corroboration"] == "ok"
    stale = {**clean, "checked_at": "2026-08-01T12:00:00+00:00"}
    assert picture(build(corroboration=stale))["corroboration"] == "attention"
    found = {**clean, "summary": {"in_scope": 3, "agree": 3, "tap_only": 1},
             "tap_only": [{"type": "dynamodb_table", "name": "lock"}]}
    doc = build(corroboration=found)
    assert picture(doc)["corroboration"] == "attention"
    assert ("boundary_not_inventoried", "tap:dynamodb_table:lock") in kinds(doc)


def test_a_corroboration_that_compared_no_relationship_needs_attention():
    report = json.loads((REPO / "tests" / "trust" / "fixtures" / "corroboration" / "report-zero-relationships.json").read_text())
    report["checked_at"] = "2026-09-25T12:00:00+00:00"
    assert picture(build(corroboration=report))["corroboration"] == "attention"


def test_a_corroboration_with_a_section_not_checked_needs_attention_and_lists_each_section():
    report = json.loads((REPO / "tests" / "trust" / "fixtures" / "corroboration" / "report-section-not-checked.json").read_text())
    report["checked_at"] = "2026-09-25T12:00:00+00:00"
    doc = build(corroboration=report)
    assert picture(doc)["corroboration"] == "attention"
    item = next(i for i in doc["picture"] if i["id"] == "corroboration")
    for name in ("boundary: agrees", "signatures: agrees", "vulnerabilities: not checked", "ksi catalog: agrees"):
        assert name in item["detail"]
    for sec in report["checks"].values():
        sec["status"] = "agrees"
    assert picture(build(corroboration=report))["corroboration"] == "ok"
    report["checks"]["live_configuration"] = {"status": "differs", "findings": [{}, {}]}
    doc = build(corroboration=report)
    assert picture(doc)["corroboration"] == "attention"
    assert "live configuration: differs (2 difference(s))" in next(i for i in doc["picture"] if i["id"] == "corroboration")["detail"]

# ---------------------------------------------------------------------------
# REQ-QUE-1: every queue item carries kind, subject, opening time, why it is a
# person's call, and the options; the escalation rate is published per kind
# with its denominator.
# ---------------------------------------------------------------------------

def test_every_queue_item_has_options_and_an_opening_time():
    doc = build(manual_settings={"checked_at": "2026-09-29T11:00:00+00:00",
                                 "checks": [{"id": "dnssec", "status": "attention", "detail": "x"}]})
    assert {d["kind"] for d in doc["decisions_pending"]} >= {
        "vdr_blocking", "vdr_undispositioned", "decision_overdue", "exception_expiring", "runtime_diverged",
        "runtime_unassessed", "trust_root_change", "boundary_untagged", "boundary_not_inventoried",
        "manual_setting", "scn_unverified", "decision_records_incomplete"}
    for d in doc["decisions_pending"]:
        assert d["kind"] and d["id"] and d["title"] and d["why_yours"], d
        assert d["options"] and all(isinstance(o, str) and o for o in d["options"]), d
        assert d["since"], d
        assert d["since_basis"] in btc.SINCE_BASES, d
        assert btc._parse_time(d["since"]) is not None or btc._parse_date(d["since"]) is not None, d


def test_options_and_since_sources_cover_every_kind():
    # One static table each, keyed like WHY_YOURS, so a new kind cannot ship
    # without its options and a documented opening-time source.
    assert set(btc.OPTIONS) == set(btc.WHY_YOURS)
    assert set(btc.SINCE_SOURCE) == set(btc.WHY_YOURS)
    assert all(len(v) >= 2 for v in btc.OPTIONS.values())
    live = build()["live_queue"]
    assert live["options"] == btc.options(TC_INPUTS.SOURCES) and live["since_source"] == btc.SINCE_SOURCE
    assert not any("{" in o for v in live["options"].values() for o in v)  # every register named is filled in


def _item(doc, kind, id_):
    return next(d for d in doc["decisions_pending"] if d["kind"] == kind and d["id"] == id_)


def test_since_is_when_the_condition_began_never_the_build_time():
    decisions = [
        dec("DEC-001", "in-force", "risk-accepted", "2026-09-01"),
        dec("DEC-010", "in-force", "risk-accepted", decided_by="Operator", decided_on="2025-09-01",
            review_by="2026-09-15"),
    ]
    vdr = {"emitted_at": "2026-09-29T09:00:00Z", "findings": [
        {"tracking_id": "f-block", "title": "b", "is_blocking": True, "final_disposition": "open",
         "first_detected": "2026-09-20T00:00:00Z"},
        {"tracking_id": "f-nodate", "title": "n", "is_blocking": False, "final_disposition": "open"},
    ]}
    doc = build(decisions=decisions, vdr=vdr,
                runtime={"emitted_at": "2026-09-27T00:00:00Z", "divergence": {"status": "converged"}},
                boundary_map={**inputs()["boundary_map"], "generated_at": "2026-09-29T11:10:00Z"})
    # The due date passed: the condition began on the due date.
    assert _item(doc, "decision_overdue", "DEC-001")["since"] == "2026-09-01"
    # A review came due on its review_by date.
    assert _item(doc, "decision_review_due", "DEC-010")["since"] == "2026-09-15"
    # An exception enters the queue when it enters the warning window.
    assert _item(doc, "exception_expiring", "a11y_error:page.html")["since"] == "2026-09-10"
    # A finding opened when it was first detected; without a detection date, the
    # VDR that first reported it is the earliest real observation.
    assert _item(doc, "vdr_blocking", "f-block")["since"] == "2026-09-20T00:00:00Z"
    nodate = _item(doc, "vdr_undispositioned", "f-nodate")
    assert nodate["since"] == "2026-09-29T09:00:00Z" and nodate["since_basis"] == "observed"
    # A stale signal went stale when its window ran out, not when it was noticed.
    assert _item(doc, "runtime_stale", "runtime-stale")["since"] == "2026-09-28T02:00:00+00:00"
    # Observed conditions open when the artifact that observed them was made.
    assert _item(doc, "boundary_untagged", "aws::iam_role::x")["since"] == "2026-09-29T11:10:00Z"
    assert _item(doc, "trust_root_change", "aws_iam_group_policy.ops")["since"] == "2026-09-29T11:00:00Z"
    assert _item(doc, "scn_unverified", "SCN-2")["since"] == "2026-09-01"
    assert not any(d["since"] == NOW.isoformat(timespec="seconds") for d in doc["decisions_pending"])


def test_an_observed_item_keeps_its_earliest_opening_time_across_deploys():
    prev = {"decisions_pending": [
        {"kind": "boundary_untagged", "id": "aws::iam_role::x", "since": "2026-09-01T00:00:00+00:00"},
        {"kind": "trust_root_change", "id": "aws_iam_group_policy.ops", "since": "2027-01-01T00:00:00+00:00"},  # future: ignored
        {"kind": "boundary_not_inventoried", "id": "declared:vendor", "since": "<script>"},  # malformed: ignored
        {"kind": "decision_overdue", "id": "DEC-001", "since": "2020-01-01"},  # intrinsic kinds are not carried
        "junk",
    ]}
    doc = build(previous=prev, boundary_map={**inputs()["boundary_map"], "generated_at": "2026-09-29T11:10:00Z"})
    assert _item(doc, "boundary_untagged", "aws::iam_role::x")["since"] == "2026-09-01T00:00:00+00:00"
    assert _item(doc, "boundary_untagged", "aws::iam_role::x")["since_basis"] == "first_observed"
    assert _item(doc, "trust_root_change", "aws_iam_group_policy.ops")["since"] == "2026-09-29T11:00:00Z"
    assert _item(doc, "boundary_not_inventoried", "declared:vendor")["since"] == "2026-09-29T11:10:00Z"
    assert _item(doc, "decision_overdue", "DEC-001")["since"] == "2026-09-01"


def test_a_queue_item_with_no_known_opening_time_fails_closed():
    bad = json.loads((REPO / "tests" / "trust" / "fixtures" / "trust-center" / "queue-item-without-opening-time.json").read_text())
    bad.pop("_about")
    with pytest.raises(SystemExit, match="opening time"):
        btc.build(inputs(**bad, runtime=None, trust_root_plan=None, vdr={"findings": []},
                         decisions=[], exceptions=[],
                         scn_register=[]), "c0ffee", NOW)


def test_escalation_rate_is_published_per_kind_with_its_denominator():
    rate = build()["escalation_rate"]
    assert rate["denominator"] == rate["resolved_by_precedent"] + rate["escalated"]
    by = rate["by_kind"]
    assert set(by) == set(btc.WHY_YOURS) - set(rate["not_measured"])
    assert rate["not_measured"] == {"vulnerability_evidence_stale": rate["not_measured"]["vulnerability_evidence_stale"]}
    for kind, k in by.items():
        assert {"escalated", "denominator", "rate", "population", "precedent"} <= set(k), kind
        assert 0 <= k["escalated"] <= k["denominator"], kind
        assert k["rate"] == (round(k["escalated"] / k["denominator"], 3) if k["denominator"] else None), kind
        assert k["precedent"] == (kind in btc.PRECEDENT_KINDS)
    # Three findings: one blocking, one undispositioned.
    assert (by["vdr_blocking"]["escalated"], by["vdr_blocking"]["denominator"]) == (1, 3)
    assert (by["vdr_undispositioned"]["escalated"], by["vdr_undispositioned"]["denominator"]) == (1, 3)
    # Three in-force decision records, one overdue; two exceptions, one expiring.
    assert (by["decision_overdue"]["escalated"], by["decision_overdue"]["denominator"]) == (1, 3)
    assert (by["exception_expiring"]["escalated"], by["exception_expiring"]["denominator"]) == (1, 2)
    assert (by["manual_setting"]["escalated"], by["manual_setting"]["denominator"]) == (0, 3)
    assert (by["scn_unverified"]["escalated"], by["scn_unverified"]["denominator"]) == (1, 2)
    # The per-kind counts add up to the queue.
    pending = build()["decisions_pending"]
    assert sum(k["escalated"] for k in by.values()) == len(pending)


def _runtime(**counts):
    doc = build(runtime={"emitted_at": "2026-09-29T10:00:00Z", "divergence": {
        "status": "converged", "regressions": [], "unassessed": [], **counts}})
    item = next(p for p in doc["picture"] if p["id"] == "runtime")
    return item, doc["escalation_rate"]["by_kind"]["runtime_diverged"]


def test_ksis_with_no_live_check_never_read_as_compared():
    # Known bad: most KSIs had no live check and the line said 46 compared.
    without = [f"KSI-X-{i:03d}" for i in range(33)]
    item, rate = _runtime(ksis_compared=13, ksis_total=46, ksis_without_live_check=without)
    assert "13 of 46 KSIs checked live" in item["detail"] and "46 KSIs compared" not in item["detail"]
    assert "No live check for 33: KSI-X-000, " in item["detail"] and "0 regressed" in item["detail"]
    assert item["status"] == "ok"  # no live check is a gap in reach, not a failure
    assert (rate["escalated"], rate["denominator"], rate["rate"]) == (0, 13, 0.0)


@pytest.mark.parametrize("counts", [
    {"ksis_compared": 46},                                                          # an older signal
    {},
    {"ksis_compared": 46, "ksis_total": 46, "ksis_without_live_check": ["KSI-A"]},  # does not add up
])
def test_a_runtime_signal_that_does_not_say_reads_as_unknown(counts):
    item, rate = _runtime(**counts)
    assert "checked live is unknown" in item["detail"] and "46" not in item["detail"]
    assert (rate["denominator"], rate["rate"]) == (None, None)


def test_the_output_records_the_governed_freshness_config():
    # REQ-GOV-1: every output records the version of the configuration it used.
    doc = build()
    fc = doc["freshness_config"]
    assert [r["layer"] for r in fc["registers"]] == ["system", "package", "trust"] and len(fc["sha256"]) == 64
    assert all(r["version"] and len(r["sha256"]) == 64 and r["decided_by"] for r in fc["registers"])
    assert fc["windows_hours"][".well-known/vdr-report.json"] == doc["freshness_windows_hours"]["vulnerability_scan"]
    assert doc["freshness_windows_hours"]["corroboration"] == fc["windows_hours"][".well-known/boundary-corroboration.json"]
    sources = {t["name"]: t["source"] for t in doc["policy_catalog"]["thresholds"]["items"]}
    assert sources["Vulnerability evidence freshness"] == "infrastructure/schemas/freshness-package.json"
    assert sources["Runtime evidence freshness"] == "infrastructure/schemas/freshness-system.json"
    assert sources["Independent corroboration freshness"] == "infrastructure/schemas/freshness-trust.json"


def test_a_signal_without_the_fedramp_id_stops_the_build():
    inp = inputs()
    del inp["signal"]["fedramp_id"]
    with pytest.raises(SystemExit, match="no FedRAMP ID"):
        btc.build(inp, "c", NOW)


# --- 20x only: no Rev5 or other-framework view --------------------------------------

def test_the_trust_center_publishes_no_rev5_or_other_framework_view():
    """The system follows FedRAMP 20x: the posture carries rule and KSI statuses
    only, and the shell renders no Rev5, CMMC, GovRAMP or TX-RAMP figures."""
    assert set(build()["posture"]) == {"rules", "ksis", "regressions"}
    trust_js = (REPO / "website" / "assets" / "js" / "trust.js").read_text().lower()
    for retired in ("rev 5", "rev5", "govramp", "txramp", "cmmc", "moderate_coverage"):
        assert retired not in trust_js


def test_each_app_lists_the_boundary_groups_that_name_it_and_the_rest_are_shared():
    apps = build()["apps"]
    assert apps == [
        {"id": "web", "component": "Web", "owner_role": "role:web-owner",
         "services": [{"group": "g-web", "label": "Web serving"}], "groups": ["g-web"]},
        {"id": "shared", "component": "Shared factory", "owner_role": "role:platform-owner",
         "services": [{"group": "g-shared", "label": "Shared keys"}], "groups": ["g-shared"]},
    ]


def test_an_app_the_offering_does_not_list_fails_closed():
    with pytest.raises(SystemExit, match="not in the offering's service list"):
        build(offering={"services": [{"name": "Something else"}]})


def test_the_shared_factory_has_no_owner_when_none_is_recorded():
    assert build(shared_owner_role=None)["apps"][-1]["owner_role"] is None


def test_a_group_naming_an_unknown_app_fails_closed():
    groups = inputs()["classification"]["groups"] + [{"key": "g-x", "zone": "system", "app": "nope"}]
    with pytest.raises(SystemExit, match="unknown apps"):
        build(classification={"groups": groups})


def test_an_app_with_no_boundary_group_fails_closed():
    with pytest.raises(SystemExit, match="has no boundary group"):
        build(apps=inputs()["apps"] + [{"id": "orphan", "component": "Web", "owner_role": None}])


def test_the_ksi_catalog_marks_statements_that_ask_for_something_done_persistently():
    cat = build()["ksi_catalog"]
    assert cat["KSI-A"] == {"name": "Doing A", "statement": "A is persistently reviewed.", "persistent": True}
    assert cat["KSI-B"]["persistent"] is False


FRAMING = json.loads((REPO / "data" / "trust-center-framing.json").read_text())
RULE_IDS = btc.frr_ids(btc._rules.load_rules()[0])


def test_the_framing_register_is_published_whole():
    assert build()["framing"]["trends"] == FRAMING["trends"]


@pytest.mark.parametrize("mutate, why", [
    (lambda f: f["frames"]["changed"].update(rules=["CDS-CSO-XXX"]), "unknown rule CDS-CSO-XXX"),
    (lambda f: f["trends"][1].update(ksis=["KSI-NOT-ONE"]), "unknown KSI KSI-NOT-ONE"),
    (lambda f: f["trends"][0].update(better="sideways"), "no better direction"),
    (lambda f: f["trends"][2].pop("why"), "does not say why"),
    (lambda f: f["seats"]["ao"].update(order=["now", "now", "changed", "believe"]), "seat ao"),
    (lambda f: f["trends"].append({"id": "made-up", "better": "up", "ksis": []}), "unknown trend made-up"),
    (lambda f: f["ask"]["questions"].pop("pr"), "every seat one to three questions"),
    (lambda f: f["ask"]["questions"].update(ao=[]), "every seat one to three questions"),
    (lambda f: f["ask"].update(prompt="Answer: {question}"), "must place {url} and {question}"),
    (lambda f: f["ask"].pop("caution"), "ask needs"),
])
def test_a_framing_register_naming_what_does_not_exist_fails_closed(mutate, why):
    f = json.loads(json.dumps(FRAMING))
    mutate(f)
    with pytest.raises(SystemExit, match=why):
        btc.build_framing(f, RULE_IDS, REAL_KSIS)


def test_the_ask_panel_wording_is_published_with_a_question_for_every_seat():
    ask = build()["framing"]["ask"]
    assert ask == FRAMING["ask"] and set(ask["questions"]) == set(FRAMING["seats"])
