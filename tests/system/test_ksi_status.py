# =============================================================================
# WS4: per-KSI block in the KSI signal.
# Every in-scope (Moderate) catalog indicator is emitted with this deploy's gate
# result for the OPA rules annotated with it, attributed as
# policies/compliance/ksi.rego attributes them at the plan stage. No attributed
# check means `not-evaluated`, never `pass`.
# =============================================================================
import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("bks", REPO / "scripts" / "package" / "build-ksi-signal.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


bks = _load()

CATALOG = {
    "KSI": {
        "MLA": {"id": "KSI-MLA", "name": "Monitoring", "indicators": [
            {"id": "KSI-MLA-LET", "name": "Logging Everything", "impact": {"low": True, "moderate": True},
             "controls": [{"control_id": "au-2"}]},
        ]},
        "IAM": {"id": "KSI-IAM", "name": "Identity", "indicators": [
            {"id": "KSI-IAM-ELP", "name": "Least Privilege", "impact": {"low": True, "moderate": True},
             "controls": [{"control_id": "ac-6"}]},
            {"id": "KSI-IAM-LOW", "name": "Low only", "impact": {"low": True, "moderate": False},
             "controls": [{"control_id": "ac-2"}]},
        ]},
        "CED": {"id": "KSI-CED", "name": "Education", "indicators": [
            {"id": "KSI-CED-RAT", "name": "Training", "impact": {"low": True, "moderate": True},
             "controls": [{"control_id": "at-2"}]},
        ]},
    }
}

COMPONENTS = [
    {"component_id": "aws::log_group::lambda", "type": "log_group",
     "attributes": {"tf_type": "aws_cloudwatch_log_group"}},
    {"component_id": "aws::iam_role::deploy", "type": "iam_role",
     "attributes": {"tf_type": "aws_iam_role"}},
]

# Injected in place of `opa inspect` (_ksi_methods.rule_annotations).
RULES = [
    {"id": "log_retention", "ksi_ids": ["KSI-MLA-LET"], "resource_types": ["aws_cloudwatch_log_group"],
     "runtime_only": False},
    {"id": "role_live_only", "ksi_ids": ["KSI-IAM-ELP"], "resource_types": ["aws_iam_role"],
     "runtime_only": True},
]


def _val(vid, ref, *violation_ids):
    return {"validation_id": vid, "policy": {"id": "terraform.compliance"},
            "result": "fail" if violation_ids else "pass", "component_refs": [ref],
            "violations": [{"id": i} for i in violation_ids]}


def _ksis(validations, rules=RULES):
    return {k["id"]: k for k in bks.build_ksi_statuses(CATALOG, COMPONENTS, validations, rules=rules)}


def test_only_moderate_in_scope_emitted():
    ksis = _ksis([])
    assert "KSI-IAM-LOW" not in ksis           # moderate=False → out of scope
    assert {"KSI-MLA-LET", "KSI-IAM-ELP", "KSI-CED-RAT"} <= set(ksis)


def test_attributed_check_that_ran_and_passed_yields_pass_with_evidence():
    k = _ksis([_val("v-1", "aws::log_group::lambda")])["KSI-MLA-LET"]
    assert k["status"] == "pass"
    assert k["method"] == "policy-validation"
    assert k["evidence"]["validation_ids"] == ["v-1"]
    assert k["controls"] == ["au-2"]


def test_failing_attributed_check_yields_fail():
    # The bad input: the same resource, with the KSI's rule reporting a violation.
    k = _ksis([_val("v-9", "aws::log_group::lambda", "log_retention")])["KSI-MLA-LET"]
    assert k["status"] == "fail"
    assert k["evidence"]["failed_validation_ids"] == ["v-9"]


def test_a_violation_of_another_rule_does_not_fail_the_ksi():
    k = _ksis([_val("v-2", "aws::log_group::lambda", "some_other_rule")])["KSI-MLA-LET"]
    assert k["status"] == "pass"
    assert k["evidence"]["failed_validation_ids"] == []


def test_validation_in_family_domain_without_attributed_rule_is_not_evaluated():
    # A passing check on an IAM-family component no longer makes an IAM KSI pass:
    # its only rule is runtime_only, so nothing attributed ran at plan.
    k = _ksis([_val("v-3", "aws::iam_role::deploy")])["KSI-IAM-ELP"]
    assert k["status"] == "not-evaluated"
    assert k["method"] == "inventory-attestation"
    assert k["evidence"]["validation_ids"] == []
    assert "aws::iam_role::deploy" in k["evidence"]["component_refs"]


def test_ksi_with_no_rules_is_not_evaluated():
    k = _ksis([_val("v-1", "aws::log_group::lambda")])["KSI-CED-RAT"]
    assert k["status"] == "not-evaluated"
    assert k["method"] == "documentation"
    assert k["evidence"]["component_refs"] == []


def test_no_validations_is_not_evaluated_everywhere():
    assert {k["status"] for k in _ksis([]).values()} == {"not-evaluated"}


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
