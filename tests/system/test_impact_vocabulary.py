"""The impact model's vocabulary (REQ-PAI-1, REQ-PAI-3; T85, T86): four
criticality tiers with the PII/CUI floor, agency scope none/one/many, who judged
the classification, and a false positive left unrated."""
import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vdr = _load("vdr_vocab", "package/build-vdr-report.py")
ksi = _load("ksi_vocab", "system/collect-inventory.py")
cr26 = _load("cr26_vocab", "package/build-cr26-vdr.py")


def test_t85_a_component_with_no_declared_tier_is_critical():
    assert vdr.criticality({"data_sensitivity": "internal"}) == "critical"
    assert vdr.criticality({"data_sensitivity": "internal", "mission_criticality": "bogus"}) == "critical"


@pytest.mark.parametrize("data", ["pii", "cui"])
def test_sensitive_data_makes_a_component_critical_whatever_it_declares(data):
    assert vdr.criticality({"data_sensitivity": data, "mission_criticality": "low"}) == "critical"


@pytest.mark.parametrize("tier", ["low", "moderate", "high", "critical"])
def test_a_declared_tier_is_used_as_declared(tier):
    assert vdr.criticality({"data_sensitivity": "internal", "mission_criticality": tier}) == tier


def test_fips_high_derives_critical_and_the_high_tier_is_only_declared():
    comp = {"type": "kms_key", "attributes": {},
            "security_category": {"confidentiality": "moderate", "integrity": "high", "availability": "low"}}
    ksi.apply_classification_defaults(comp)
    assert comp["attributes"]["classification"]["mission_criticality"] == "critical"
    assert "high" not in ksi._ORDINAL_TO_CRITICALITY.values()


@pytest.mark.parametrize(("tag", "scope"), [("none", "none"), ("single", "one"), ("one", "one"),
                                            ("multi", "many"), ("many", "many"), (None, "many"), ("bogus", "many")])
def test_agency_scope_reads_the_tag_values_as_the_methods_terms(tag, scope):
    assert vdr.agencies({} if tag is None else {"agency_scope": tag}) == scope


def test_who_classified_and_judged_is_read_from_the_resources_tags():
    state = {"values": {"root_module": {"resources": [
        {"type": "aws_s3_bucket", "name": "logs", "values": {
            "bucket": "b", "tags_all": {"DataClassifiedBy": "isso", "CriticalityJudgedBy": "mission-owner"}}},
        {"type": "aws_s3_bucket", "name": "website", "values": {"bucket": "w"}},
    ]}}}
    by_name = {c["attributes"].get("tf_name"): c["attributes"]["classification"]
               for c in ksi.build_cloud_components(state, {})}
    assert by_name["logs"]["data_classified_by"] == "isso"
    assert by_name["logs"]["criticality_judged_by"] == "mission-owner"
    assert "criticality_judged_by" not in by_name["website"]


def test_t86_an_unrated_false_positive_publishes_no_rating_in_the_cr26_vdr():
    f = {"tracking_id": "fp-1", "first_detected": "2026-11-01T00:00:00Z", "first_evaluated": "2026-11-01T00:00:00Z",
         "source": "checkov", "title": "x", "pain": None, "current_pain": None,
         "internet_reachable": False, "likely_exploitable": False, "current_disposition": "false-positive"}
    rec = cr26.detail(f)
    assert "currentRating" not in rec
    assert rec["finalDisposition"] == "False Positive"
    assert rec["potentialAgencyImpact"].startswith("Not rated")


def test_t86_the_rating_history_records_the_change_to_not_rated():
    prior = {"rating_history": [{"at": "2026-11-01T00:00:00+00:00", "pain": "N2", "lev": True, "irv": True,
                                 "reason": "first evaluation"}]}
    from datetime import datetime, timezone
    hist = vdr.rating_history({}, prior, datetime(2026, 12, 15, tzinfo=timezone.utc), None, True, True,
                              {"voided": []})
    assert hist["rating_history"][-1]["reason"] == "re-evaluation: pain N2->not rated"
    assert hist["completed_reductions"] == []


def test_the_isso_judged_the_accounts_criticality():
    """The account carries no tags, so its judgment is declared in the builder.
    Criticality is to the system, and the account can act on every component."""
    comp = ksi.build_account_component([{"component_id": "aws::iam_role::x", "type": "iam_role",
                                         "native_id": "arn:aws:iam::123456789012:role/x", "attributes": {}}])
    assert comp is not None
    assert comp["attributes"]["classification"]["criticality_judged_by"] == "isso"
    assert comp["attributes"]["classification"]["mission_criticality"] == "critical"


def test_the_isso_judged_the_types_that_carry_no_tag():
    for typ in ("iam_group", "iam_policy", "dns_zone", "tls_certificate", "security_hub"):
        comp = {"type": typ, "attributes": {"classification": {}}}
        ksi.apply_classification_authors(comp, {})
        assert comp["attributes"]["classification"]["criticality_judged_by"] == "isso", typ


def test_a_tag_still_wins_and_a_taggable_type_without_one_stays_unjudged():
    comp = {"type": "iam_policy", "attributes": {"classification": {}}}
    ksi.apply_classification_authors(comp, {"tags_all": {"CriticalityJudgedBy": "mission-owner"}})
    assert comp["attributes"]["classification"]["criticality_judged_by"] == "mission-owner"
    comp = {"type": "iam_role", "attributes": {"classification": {}}}
    ksi.apply_classification_authors(comp, {})
    assert "criticality_judged_by" not in comp["attributes"]["classification"]
