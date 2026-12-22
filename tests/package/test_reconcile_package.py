# =============================================================================
# Reconciliation, package layer (scripts/package/reconcile-package.py): one test per
# invariant, driven by a hermetic clean set that is mutated to trigger each
# violation. Also asserts the committed broken fixture under
# tests/system/fixtures/broken/ fails the gate (the Done-check).
# =============================================================================
import copy
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "system" / "fixtures"


def _load():
    spec = importlib.util.spec_from_file_location("reconcile_package", REPO / "scripts" / "package" / "reconcile-package.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


rc = _load()

SIGNAL_ID = "11111111-1111-4111-8111-111111111111"
COMMIT = "abc123"
# The AWS-documentation example account. Nothing here validates or asserts the
# value, so it stays synthetic rather than naming the real one in a public repo.
ACCOUNT = "123456789012"
ARN_LAMBDA = f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:app"
ARN_BUCKET = "arn:aws:s3:::samaydlette.com"

REGISTER = {"schema": "decisions/1", "decisions": [
    {"id": "DEC-005", "former_id": "POAM-005", "title": "fixed", "status": "closed", "disposition": "remediated",
     "justification": "fixed", "applies_to": {"check_ids": [], "vuln_ids": [], "resources": []}},
    {"id": "DEC-007", "former_id": "POAM-007", "title": "CloudFront WAF not attached", "status": "in-force",
     "disposition": "risk-accepted", "justification": "SC-7 met via managed interfaces", "decided_by": "Operator",
     "decided_on": "2026-01-01", "review_by": "2027-01-01",
     "applies_to": {"check_ids": ["CKV_AWS_68"], "vuln_ids": [], "resources": []}},
]}


def clean_set():
    """A minimal artifact set that satisfies every invariant."""
    signal = {
        "signal_id": SIGNAL_ID,
        "emitted_at": "2026-06-13T15:00:00Z",
        "categorization": {"impact_level": "Moderate"},
        "provenance": {"source": {"commit": COMMIT}},
        "components": [
            {"component_id": "aws::function::app", "type": "function",
             "resource_type": "AWS::Lambda::Function", "native_id": ARN_LAMBDA},
            {"component_id": "aws::object_store::website", "type": "object_store",
             "resource_type": "AWS::S3::Bucket", "native_id": ARN_BUCKET},
        ],
    }
    sdr = {"record_type": "security-decision-record", "impact_level": "Moderate", "ksi_signal_id": SIGNAL_ID}
    cpo = {"package_type": "certification-package-overview", "impact_level": "Moderate",
           "ksi_signal_id": SIGNAL_ID}
    vdr = {"impact_level": "Moderate", "class": "C", "ksi_signal_id": SIGNAL_ID,
           "findings": [{"tracking_id": "CKV_AWS_18-app", "component_id": "aws::function::app",
                         "decision_id": "DEC-007"}],
           "risk_accepted": [{"tracking_id": "CKV_AWS_68", "decision_id": "DEC-007"}]}
    checkov = "skip-check:\n  - CKV_AWS_68\n"
    return dict(signal=signal, sdr=sdr, cpo=cpo, vdr=vdr, checkov_text=checkov, register=copy.deepcopy(REGISTER))


def _record(s, rid):
    return next(r for r in s["register"]["decisions"] if r["id"] == rid)


def test_clean_set_passes_all():
    s = clean_set()
    v = rc.run_all(**s, collected={"components": s["signal"]["components"]})
    assert v == [], v


def test_b_referential_catches_a_finding_on_a_component_outside_the_inventory():
    s = clean_set()
    s["vdr"]["findings"][0]["component_id"] = "aws::function::ghost"
    v = rc.check_b_referential(s["signal"], s["vdr"])
    assert v == ["(b) VDR finding 'CKV_AWS_18-app' names component 'aws::function::ghost', "
                 "which is not in the inventory"]


def test_b_referential_checks_every_disposition_bucket():
    s = clean_set()
    s["vdr"]["risk_accepted"][0]["component_id"] = "aws::object_store::gone"
    assert any("aws::object_store::gone" in x for x in rc.check_b_referential(s["signal"], s["vdr"]))


def test_b_referential_leaves_an_unresolved_finding_to_the_builder():
    # The builder marks a finding it could not attribute (component_id null,
    # unresolved_component true) and rates it fail-safe; (b) checks only the
    # components findings do name.
    s = clean_set()
    s["vdr"]["findings"][0].update(component_id=None, unresolved_component=True)
    assert rc.check_b_referential(s["signal"], s["vdr"]) == []


def test_c_uncategorized_suppression_fails():
    s = clean_set()
    s["checkov_text"] = "skip-check:\n  - CKV_AWS_68\n  - CKV_AWS_999\n"  # 999 has no record
    v = rc.check_c_suppressions(rc.parse_checkov_skips(s["checkov_text"]), s["register"], s["vdr"])
    assert any("CKV_AWS_999" in x and "uncategorized" in x for x in v)


def test_c_a_suppression_whose_record_is_closed_is_uncategorized():
    s = clean_set()
    rec = _record(s, "DEC-007")
    rec.update(status="closed", disposition="remediated")
    v = rc.check_c_suppressions(rc.parse_checkov_skips(s["checkov_text"]), s["register"], s["vdr"])
    assert any("CKV_AWS_68" in x and "uncategorized" in x for x in v)


def test_c_risk_accepted_needs_vdr_decision_id():
    s = clean_set()
    s["vdr"]["risk_accepted"] = []  # DEC-007 no longer has a decision_id in the VDR
    v = rc.check_c_suppressions(rc.parse_checkov_skips(s["checkov_text"]), s["register"], s["vdr"])
    assert any("no non-null decision_id" in x for x in v)


@pytest.mark.parametrize("art", ["sdr", "cpo"])
def test_d_impact_catches_a_low_sdr_or_cpo(art):
    s = clean_set()
    s[art]["impact_level"] = "Low"
    v = rc.check_d_impact(s["signal"], s["sdr"], s["cpo"], s["vdr"])
    assert v == [f"(d) {art} impact level is 'low', expected 'moderate'"]


@pytest.mark.parametrize("art", ["sdr", "cpo"])
def test_d_impact_catches_an_sdr_or_cpo_with_no_impact_level(art):
    s = clean_set()
    del s[art]["impact_level"]
    v = rc.check_d_impact(s["signal"], s["sdr"], s["cpo"], s["vdr"])
    assert v == [f"(d) {art} carries no extractable impact level"]


@pytest.mark.parametrize("art", ["sdr", "cpo"])
def test_d_impact_never_reads_a_class_as_an_impact_level(art):
    """A FedRAMP 20x class is an assurance level; "Class C" in an impact field is a mismatch, not Moderate."""
    s = clean_set()
    s[art]["impact_level"] = "Class C"
    v = rc.check_d_impact(s["signal"], s["sdr"], s["cpo"], s["vdr"])
    assert v == [f"(d) {art} impact level is 'class c', expected 'moderate'"]


@pytest.mark.parametrize("art", ["vdr", "sdr", "cpo"])
def test_e_binding_catches_mismatched_signal_id(art):
    s = clean_set()
    s[art]["ksi_signal_id"] = "99999999-9999-4999-8999-999999999999"
    v = rc.check_e_binding(s["signal"], s["sdr"], s["cpo"], s["vdr"])
    assert v == [f"(e) {art} signal_id '99999999-9999-4999-8999-999999999999' != inventory signal_id '{SIGNAL_ID}'"]


def test_h_finding_without_decision_id_fails():
    # An open finding with no decision_id is exactly the audit's failure mode.
    s = clean_set()
    s["vdr"]["findings"] = [{"tracking_id": "checkov-CKV_AWS_356-r1", "current_disposition": "open"}]
    v = rc.check_h_finding_coverage(s["vdr"], s["register"])
    assert any("checkov-CKV_AWS_356-r1" in x and "no decision_id" in x for x in v)


def test_h_finding_with_unknown_decision_id_fails():
    s = clean_set()
    s["vdr"]["false_positives"] = [{"tracking_id": "CKV_X", "decision_id": "DEC-404"}]
    v = rc.check_h_finding_coverage(s["vdr"], s["register"])
    assert any("DEC-404" in x and "not in the decision register" in x for x in v)


def test_h_finding_resolving_to_a_closed_decision_fails():
    # A remediated record is history, not a decision in force: a finding that
    # still cites it is an undecided finding.
    s = clean_set()
    s["vdr"]["findings"] = [{"tracking_id": "f1", "current_disposition": "false-positive", "decision_id": "DEC-005"}]
    v = rc.check_h_finding_coverage(s["vdr"], s["register"])
    assert any("f1" in x and "a closed decision" in x for x in v)


def test_h_a_former_poam_id_is_not_a_decision_id():
    # Findings carry the record's own ID; the former ID only resolves narrative text (j).
    s = clean_set()
    s["vdr"]["findings"] = [{"tracking_id": "f1", "current_disposition": "risk-accepted", "decision_id": "POAM-007"}]
    assert rc.check_h_finding_coverage(s["vdr"], s["register"])


def test_h_passes_when_every_finding_resolves():
    s = clean_set()
    s["vdr"]["false_positives"] = [{"tracking_id": "CKV_AWS_68", "decision_id": "DEC-007"}]
    assert rc.check_h_finding_coverage(s["vdr"], s["register"]) == []


def test_j_unknown_decision_reference_fails():
    s = clean_set()
    s["signal"]["components"][0]["baseline_configuration"] = "hardened per POAM-999"
    v = rc.check_j_decision_id_validity(s["signal"], s["sdr"], s["cpo"], s["vdr"], s["register"])
    assert any("POAM-999" in x and "(j)" in x for x in v)


def test_j_retired_id_is_referenceable():
    s = clean_set()
    s["sdr"]["note"] = "multi-region declined; see POAM-016 (retired)"
    v = rc.check_j_decision_id_validity(s["signal"], s["sdr"], s["cpo"], s["vdr"], s["register"])
    assert v == [], v


def test_j_register_items_and_valid_refs_pass():
    s = clean_set()
    s["signal"]["components"][0]["baseline_configuration"] = "throttled (POAM-007; now DEC-007)"
    v = rc.check_j_decision_id_validity(s["signal"], s["sdr"], s["cpo"], s["vdr"], s["register"])
    assert v == [], v


@pytest.mark.parametrize("art", ["sdr", "cpo"])
def test_j_reads_the_sdr_and_cpo(art):
    s = clean_set()
    s[art]["note"] = "see DEC-998"
    v = rc.check_j_decision_id_validity(s["signal"], s["sdr"], s["cpo"], s["vdr"], s["register"])
    assert v == [f"(j) {art} references DEC-998, which is neither a decision record nor a retired ID"]


def test_j_unknown_dec_reference_fails():
    s = clean_set()
    s["vdr"]["note"] = "see DEC-999"
    v = rc.check_j_decision_id_validity(s["signal"], s["sdr"], s["cpo"], s["vdr"], s["register"])
    assert any("DEC-999" in x for x in v)


# --- (a), the package half: the signal carries exactly the collected inventory ------------

def test_a_the_signal_carries_the_collected_inventory():
    s = clean_set()
    assert rc.check_a_signal_carries_inventory(s["signal"], {"components": s["signal"]["components"]}) == []


def test_a_a_collected_resource_missing_from_the_signal_fails():
    s = clean_set()
    extra = {"component_id": "aws::secret::db", "native_id": f"arn:aws:secretsmanager:us-east-2:{ACCOUNT}:secret:db"}
    v = rc.check_a_signal_carries_inventory(s["signal"], {"components": [*s["signal"]["components"], extra]})
    assert "(a) collected component aws::secret::db is not in the KSI signal" in v
    assert "(a) resource arn:aws:secretsmanager:us-east-2:ACCOUNT:secret:db is missing from the KSI signal" in v
    assert not any(ACCOUNT in x for x in v)


def test_a_a_signal_component_that_was_not_collected_fails():
    s = clean_set()
    v = rc.check_a_signal_carries_inventory(s["signal"], {"components": s["signal"]["components"][:1]})
    assert "(a) KSI signal component aws::object_store::website was not collected" in v


def test_a_compares_the_redacted_signal_with_the_unredacted_collection():
    """The signal is published with ACCOUNT in place of the account ID; the collection is not."""
    s = clean_set()
    redacted = json.loads(json.dumps(s["signal"]).replace(ACCOUNT, "ACCOUNT"))
    assert rc.check_a_signal_carries_inventory(redacted, {"components": s["signal"]["components"]}) == []


def _system_handoff(tmp_path):
    p = tmp_path / "system.json"
    p.write_text(json.dumps({"schema": "reconcile-handoff/1", "layer": "system", "held": ["a"], "deferred": ["i"]}))
    return p


def test_the_committed_collection_mismatch_fails_the_gate(tmp_path):
    """Known-bad fixture: a collected inventory with a resource the signal does not carry."""
    clean = FIXTURES / "clean"
    bad = REPO / "tests" / "package" / "fixtures" / "reconcile" / "collected-not-in-signal.json"
    code = rc.main(["--artifacts-dir", str(clean), "--checkov", str(clean / ".checkov.yaml"),
                    "--decisions", str(clean / "decisions.json"), "--system-handoff", str(_system_handoff(tmp_path)),
                    "--collected", str(bad), "--handoff", str(tmp_path / "package.json")])
    assert code == 1 and not (tmp_path / "package.json").exists()


def test_a_held_by_the_system_gate_needs_the_collection_it_checked(tmp_path):
    clean = FIXTURES / "clean"
    with pytest.raises(SystemExit, match="--collected"):
        rc.main(["--artifacts-dir", str(clean), "--decisions", str(clean / "decisions.json"),
                 "--system-handoff", str(_system_handoff(tmp_path)), "--handoff", str(tmp_path / "package.json")])


# --- the gate end to end ---------------------------------------------------------------------

def test_committed_broken_fixture_fails_via_main(tmp_path):
    """The Done-check: the gate exits non-zero on the committed broken fixture and hands nothing on."""
    broken = FIXTURES / "broken"
    assert rc.main(["--artifacts-dir", str(broken), "--checkov", str(broken / ".checkov.yaml"),
                    "--decisions", str(broken / "decisions.json"), "--handoff", str(tmp_path / "h.json")]) == 1
    assert not (tmp_path / "h.json").exists()


def test_committed_clean_fixture_passes_and_hands_on_what_held(tmp_path):
    clean = FIXTURES / "clean"
    out = tmp_path / "h.json"
    assert rc.main(["--artifacts-dir", str(clean), "--checkov", str(clean / ".checkov.yaml"),
                    "--decisions", str(clean / "decisions.json"), "--handoff", str(out)]) == 0
    # Without the system gate's hand-off (an outside verifier has no live AWS), (a) and (i) are deferred.
    doc = json.loads(out.read_text())
    modes = doc.pop("modes")
    assert doc == {"schema": "reconcile-handoff/1", "layer": "package",
                   "held": ["b", "c", "d", "e", "h", "j"], "deferred": ["a", "i"]}
    # It hands on every reconciliation check's mode exactly as the register records it.
    register = json.loads((REPO / "infrastructure" / "schemas" / "gate-modes.json").read_text())
    assert modes == {e["check"]: {"gate": e["gate"], "mode": e["mode"]} for e in register["checks"]
                     if e["check"].startswith("reconcile.")}


def test_g_and_k_are_retired():
    # (g) compared two copies of the POA&M; the register is one copy. (k) bound a bundle no longer published.
    # Their letters leave the titles and the gate-mode register together, and are not reused.
    import _reconcile
    assert not {"g", "k"} & set(_reconcile.INVARIANT_TITLES)
    modes = json.dumps(json.loads((REPO / "infrastructure" / "schemas" / "gate-modes.json").read_text()))
    assert "reconcile.g" not in modes and "reconcile.k" not in modes
