# Unit tests for policies/compliance/ksi.rego.
package compliance.ksi_test

import data.compliance.ksi

s3_rule := {"id": "versioning_disabled", "ksi_ids": ["KSI-A"], "resource_types": ["aws_s3_bucket"]}

read_rule := {"id": "resource_read_error", "ksi_ids": ["KSI-B"], "resource_types": ["*"], "runtime_only": true}

obs(stage, tf_type, ids) := {"stage": stage, "tf_type": tf_type, "violation_ids": ids}

base := {"ksis": ["KSI-A", "KSI-B", "KSI-C"], "rules": [], "observations": [], "checks": [], "not_applicable": []}

run(inp) := r if {
	r := ksi.result with input as object.union(base, inp)
}

test_plan_and_live_of_one_rule_are_two_methods if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_s3_bucket", [])]})
	r.ksis["KSI-A"].status == "Implemented"
	r.ksis["KSI-A"].passing == 2
	not "KSI-A" in r.short
}

test_a_rule_counts_only_where_a_matching_resource_was_evaluated if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_cloudfront_distribution", [])]})
	r.ksis["KSI-A"].passing == 1
	r.ksis["KSI-A"].status == "Partially Implemented"
	"KSI-A" in r.short
}

test_a_violation_fails_the_method if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_s3_bucket", ["versioning_disabled"])]})
	r.ksis["KSI-A"].status == "Not Demonstrated"
	r.ksis["KSI-A"].failing == ["opa:versioning_disabled@live"]
}

test_another_rules_violation_does_not_fail_this_one if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", ["weak_tls"]), obs("live", "aws_s3_bucket", [])]})
	r.ksis["KSI-A"].status == "Implemented"
}

test_an_unread_resource_leaves_its_rules_unjudged if {
	r := run({"rules": [s3_rule], "observations": [
		obs("plan", "aws_s3_bucket", []),
		obs("live", "aws_s3_bucket", []),
		obs("live", "aws_s3_bucket", ["resource_read_error"]),
	]})
	k := r.ksis["KSI-A"]
	k.passing == 1
	k.failing == []
	k.unjudged == ["opa:versioning_disabled@live"]
	k.status == "Partially Implemented"
	["unjudged", "opa:versioning_disabled", "live"] in kinds(r)
	not ["failed", "opa:versioning_disabled", "live"] in kinds(r)
}

test_each_way_of_not_judging_earns_no_credit if {
	every id in ["resource_read_error", "config_error", "input_error"] {
		r := run({"rules": [s3_rule], "observations": [obs("live", "aws_s3_bucket", [id])]})
		r.ksis["KSI-A"].passing == 0
		r.ksis["KSI-A"].status == "Not Demonstrated"
	}
}

test_a_violation_outranks_an_unread_resource if {
	r := run({"rules": [s3_rule], "observations": [
		obs("live", "aws_s3_bucket", ["versioning_disabled"]),
		obs("live", "aws_s3_bucket", ["resource_read_error"]),
	]})
	r.ksis["KSI-A"].failing == ["opa:versioning_disabled@live"]
	r.ksis["KSI-A"].unjudged == []
}

test_an_unread_resource_of_another_type_changes_nothing if {
	r := run({"rules": [s3_rule], "observations": [obs("live", "aws_s3_bucket", []), obs("live", "aws_kms_key", ["resource_read_error"])]})
	r.ksis["KSI-A"].passing == 1
	r.ksis["KSI-A"].unjudged == []
}

test_the_read_error_rule_itself_fails if {
	r := run({"rules": [read_rule], "observations": [obs("live", "aws_kms_key", ["resource_read_error"])]})
	r.ksis["KSI-B"].failing == ["opa:resource_read_error@live"]
	r.ksis["KSI-B"].unjudged == []
}

test_runtime_only_rules_count_at_live_only if {
	r := run({"rules": [read_rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_kms_key", [])]})
	r.ksis["KSI-B"].methods == [{"method": "opa:resource_read_error", "stage": "live", "passed": true}]
}

test_plan_only_rules_earn_no_live_credit if {
	rule := object.union(s3_rule, {"plan_only": true})
	r := run({"rules": [rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_s3_bucket", [])]})
	r.ksis["KSI-A"].methods == [{"method": "opa:versioning_disabled", "stage": "plan", "passed": true}]
}

test_checks_that_ran_count_per_stage if {
	checks := [
		{"key": "grype", "ksis": ["KSI-C"], "stage": "deploy", "ran": true, "passed": true},
		{"key": "grype", "ksis": ["KSI-C"], "stage": "nightly", "ran": true, "passed": true},
		{"key": "zap", "ksis": ["KSI-C"], "stage": "nightly", "ran": false, "passed": false},
	]
	r := run({"checks": checks})
	r.ksis["KSI-C"].passing == 2
	r.ksis["KSI-C"].status == "Implemented"
}

test_a_failing_check_blocks_implemented if {
	checks := [
		{"key": "a", "ksis": ["KSI-C"], "stage": "deploy", "ran": true, "passed": true},
		{"key": "b", "ksis": ["KSI-C"], "stage": "deploy", "ran": true, "passed": true},
		{"key": "c", "ksis": ["KSI-C"], "stage": "nightly", "ran": true, "passed": false},
	]
	r := run({"checks": checks})
	r.ksis["KSI-C"].status == "Not Demonstrated"
	r.ksis["KSI-C"].failing == ["check:c@nightly"]
}

test_an_unknown_stage_does_not_count if {
	r := run({"checks": [{"key": "a", "ksis": ["KSI-C"], "stage": "someday", "ran": true, "passed": true}]})
	r.ksis["KSI-C"].passing == 0
}

test_only_an_approved_scope_cut_is_not_applicable if {
	na := [{"ksi_id": "KSI-A", "approved": true}, {"ksi_id": "KSI-B", "approved": false}]
	r := run({"not_applicable": na})
	r.ksis["KSI-A"].status == "Not Applicable"
	r.ksis["KSI-B"].status == "Not Demonstrated"
	r.short == ["KSI-B", "KSI-C"]
}

test_only_an_approved_impractical_entry_is_impractical_and_it_stays_short if {
	imp := [{"ksi_id": "KSI-A", "approved": true}, {"ksi_id": "KSI-B", "approved": false}]
	r := run({"impractical": imp})
	r.ksis["KSI-A"].status == "Impractical"
	r.ksis["KSI-B"].status == "Not Demonstrated"
	r.short == ["KSI-A", "KSI-B", "KSI-C"]
}

test_an_impractical_ksi_with_two_passing_methods_is_implemented if {
	checks := [
		{"key": "a", "ksis": ["KSI-A"], "stage": "deploy", "ran": true, "passed": true},
		{"key": "b", "ksis": ["KSI-A"], "stage": "nightly", "ran": true, "passed": true},
	]
	r := run({"checks": checks, "impractical": [{"ksi_id": "KSI-A", "approved": true}]})
	r.ksis["KSI-A"].status == "Implemented"
}

two_passing := [
	{"key": "a", "ksis": ["KSI-A", "KSI-B"], "stage": "deploy", "ran": true, "passed": true},
	{"key": "b", "ksis": ["KSI-A", "KSI-B"], "stage": "nightly", "ran": true, "passed": true},
]

test_an_approved_partial_entry_keeps_two_passing_methods_short_of_implemented if {
	part := [{"ksi_id": "KSI-A", "approved": true}, {"ksi_id": "KSI-B", "approved": false}]
	r := run({"checks": two_passing, "partial": part})
	r.ksis["KSI-A"].status == "Partially Implemented"
	r.ksis["KSI-A"].passing == 2
	r.ksis["KSI-B"].status == "Implemented"
	not "no-plan" in {f.kind | some f in r.findings}
}

test_a_failing_method_rules_out_partially_implemented if {
	checks := [
		{"key": "a", "ksis": ["KSI-A"], "stage": "deploy", "ran": true, "passed": true},
		{"key": "b", "ksis": ["KSI-A"], "stage": "nightly", "ran": true, "passed": false},
	]
	r := run({"checks": checks, "partial": [{"ksi_id": "KSI-A", "approved": true}]})
	r.ksis["KSI-A"].status == "Not Demonstrated"
}

test_an_approved_partial_entry_with_no_passing_method_is_not_demonstrated if {
	r := run({"partial": [{"ksi_id": "KSI-A", "approved": true}]})
	r.ksis["KSI-A"].status == "Not Demonstrated"
}

test_partially_implemented_without_an_approved_plan_is_a_finding if {
	one := [{"key": "a", "ksis": ["KSI-A"], "stage": "deploy", "ran": true, "passed": true}]
	r := run({"checks": one, "partial": [{"ksi_id": "KSI-A", "approved": false}]})
	r.ksis["KSI-A"].status == "Partially Implemented"
	["no-plan", "", ""] in kinds(r)
}

kinds(r) := {[f.kind, f.method, f.stage] | some f in r.findings}

test_a_check_that_did_not_run_is_a_finding if {
	r := run({"checks": [{"key": "a", "ksis": ["KSI-C"], "stage": "nightly", "ran": false, "passed": false, "why": "stale"}]})
	r.findings == [{"kind": "not-run", "method": "check:a", "stage": "nightly", "ksis": ["KSI-C"], "why": "stale"}]
}

test_a_rule_with_nothing_to_evaluate_is_a_finding if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", [])]})
	kinds(r) == {["no-evaluation", "opa:versioning_disabled", "live"], ["no-plan", "", ""]}
}

test_a_failed_method_is_a_finding if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", ["versioning_disabled"]), obs("live", "aws_s3_bucket", [])]})
	kinds(r) == {["failed", "opa:versioning_disabled", "plan"]}
}

test_a_rule_that_governs_no_resource_type_is_not_a_gap if {
	r := run({"rules": [{"id": "input_error", "ksi_ids": ["KSI-A"], "resource_types": []}]})
	r.findings == []
}

test_everything_verified_has_no_findings if {
	r := run({"rules": [s3_rule], "observations": [obs("plan", "aws_s3_bucket", []), obs("live", "aws_s3_bucket", [])]})
	r.findings == []
}
