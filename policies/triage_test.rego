# Unit tests for policies/triage.rego. data.rules is a cut-down copy of the
# three FedRAMP rules the policy reads; the Python tests run it against the
# pinned file (tests/system/test_triage_policy.py).
package vdr.triage_test

import data.vdr.triage

day := ((24 * 60) * 60) * 1000000000

now := 1000 * day

cells(irv_lev, nirv_lev, nlev) := {
	"irv_lev": {"timeframe_type": "days", "timeframe_num": irv_lev},
	"nirv_lev": {"timeframe_type": "days", "timeframe_num": nirv_lev},
	"nlev": {"timeframe_type": "days", "timeframe_num": nlev},
}

rules := {"FRR": {
	"VDR": {"data": {"all": {"TFR": {"VDR-TFR-PVR": {"varies_by_class": {"c": {"pain_timeframes": {
		"1": {},
		"2": cells(48, 128, 192),
		"3": cells(16, 32, 128),
		"4": cells(4, 8, 64),
		"5": cells(2, 4, 16),
	}}}}}}}},
	"VER": {"data": {"all": {
		"TFR": {"VER-TFR-MAV": {"timeframe_type": "days", "timeframe_num": 192}},
		"EVA": {"VER-EVA-EPA": {"following_information_bullets": [
			"**N0**: extremely unlikely", "**N1**: minimal", "**N2**: narrow",
			"**N3**: disruptive, one agency", "**N4**: debilitating, one", "**N5**: debilitating, many",
		]}},
	}}},
}}

base := {
	"id": "f1", "kind": "finding", "pain": "N2", "is_kev": false, "exploitation": null,
	"metrics": {}, "epss": null, "fully_mitigated": false,
	"reach": {"observed": false, "component_id": "c", "is_package": false, "declared": true},
	"mitigation": null, "check_decision": null, "register": null,
	"advisory": "CVE-1", "resource": "pkg:npm/a@1", "fix_state": null,
	"clock": {"start_ns": now, "first_evaluated_ns": now},
}

floor_metrics := {"AV": "N", "PR": "N", "UI": "N", "C": "H", "I": "N", "A": "N"}

no_impact := {"AV": "N", "PR": "N", "UI": "N", "C": "N", "I": "N", "A": "N"}

run(items, overrides) := ds if {
	ds := triage.decisions with data.rules as rules
		with input as {
			"cert_class": "c", "now_ns": now, "today": "2026-11-03", "epss_threshold": 0.1, "margin_days": 5,
			"lev_overrides": overrides, "items": items,
		}
}

one(patch) := run([object.union(base, patch)], {})[0]

errs(items) := es if {
	es := triage.errors with data.rules as rules
		with input as {"cert_class": "c", "now_ns": now, "today": "2026-11-03", "epss_threshold": 0.1, "margin_days": 5, "items": items}
}

# ---- Figure 7, first match decides -------------------------------------------------
test_fully_mitigated_first if {
	d := one({"is_kev": true, "fully_mitigated": true})
	d.lev == false
	d.lev_basis == "fully-mitigated"
	d.pain == "N0"
	d.needs_remediation == false
}

test_kev_before_floor if one({"is_kev": true, "metrics": floor_metrics}).lev_basis == "known-exploited"

test_exploitation_observed if one({"exploitation": "Active", "epss": 0.0}).lev_basis == "exploitation-observed"

test_floor_beats_a_low_score if {
	d := one({"metrics": floor_metrics, "epss": 0.001})
	d.lev == true
	d.lev_basis == "floor"
}

test_floor_needs_irv if {
	d := one({"metrics": floor_metrics, "epss": 0.001, "reach": object.union(base.reach, {"declared": false})})
	d.lev == false
	d.lev_basis == "prediction"
}

test_no_direct_impact if {
	d := one({"metrics": no_impact})
	d.lev == false
	d.lev_basis == "no-direct-impact"
}

test_prediction_at_threshold if one({"epss": 0.1}).lev == true

test_no_score_is_lev if one({}).lev_basis == "no-score"

# ---- reachability -------------------------------------------------------------------
test_unresolved_is_irv if {
	d := one({"reach": {"observed": false, "component_id": null, "is_package": false, "declared": false}})
	d.irv == true
	d.irv_basis == "unresolved"
}

test_package_host_unrecorded if {
	d := one({"reach": object.union(base.reach, {"is_package": true, "declared": false})})
	d.irv_basis == "package-host-unrecorded"
}

test_not_reachable_mitigation if {
	d := one({"mitigation": {"id": "M", "valid": true, "effect": "not-reachable"}})
	d.irv == false
	d.irv_basis == "mitigation"
}

test_void_mitigation_changes_nothing if {
	d := one({"mitigation": {"id": "M", "valid": false, "effect": "full"}})
	d.fully_mitigated == false
	d.irv_basis == "inventory"
}

# ---- mitigations and overrides never clear a KEV -------------------------------------
test_nlev_mitigation_not_for_kev if {
	d := one({"is_kev": true, "mitigation": {"id": "M", "valid": true, "effect": "not-likely-exploitable"}})
	d.lev == true
}

override := {"O1": {
	"advisory": "CVE-1", "selector": "pkg:npm/*", "exclusions": [],
	"lev": false, "review_by": "2027-01-01",
}}

test_override_applies_by_selector if run([base], override)[0].lev_override == "O1"

test_override_lapses if {
	lapsed := {"O1": object.union(override.O1, {"review_by": "2026-11-02"})}
	run([base], lapsed)[0].lev_override == null
}

test_override_never_clears_kev if run([object.union(base, {"is_kev": true})], override)[0].lev_override == null

# ---- dispositions ---------------------------------------------------------------------
reg(entry) := {"key": "CVE-1", "entry": entry}

test_register_in_force_closes if {
	d := one({"register": reg({"disposition": "operational-requirement", "decision_id": "P1", "review_by": "2027-01-01"})})
	d.record_status == "in-force"
	d.closed == true
	d.decision_id == "P1"
}

test_lapsed_record_is_absent if {
	d := one({"register": reg({"disposition": "accepted", "decision_id": "P1", "review_by": "2026-11-02"})})
	d.record_status == "lapsed"
	d.disposition == null
	d.closed == false
}

test_false_positive_naming_a_control_is_invalid if {
	d := one({"register": reg({"disposition": "false-positive", "decision_id": "P1", "mitigation": "M"})})
	d.record_status == "invalid"
}

# T86: a false positive in force is listed but not rated, and has no timeframe.
test_t86_a_false_positive_is_not_rated if {
	d := one({"pain": "N4", "register": reg({"disposition": "false-positive", "decision_id": "P1"})})
	d.pain == null
	d.sla_days == null
	d.due_ns == null
	count(errs([object.union(base, {"pain": "N4", "register": reg({"disposition": "false-positive", "decision_id": "P1"})})])) == 0
}

test_a_lapsed_false_positive_is_rated if {
	d := one({"pain": "N4", "register": reg({"disposition": "false-positive", "decision_id": "P1", "review_by": "2026-11-02"})})
	d.record_status == "lapsed"
	d.pain == "N4"
}

test_vendor_dependency_lapses_without_not_fixed if {
	d := one({"register": reg({"disposition": "vendor-dependency", "decision_id": "P1"})})
	d.record_status == "invalid"
}

test_vendor_dependency_in_force_stays_on_the_clock if {
	d := one({"fix_state": "not-fixed", "register": reg({"disposition": "vendor-dependency", "decision_id": "P1"})})
	d.record_status == "in-force"
	d.closed == false
}

test_unknown_term_is_invalid if {
	d := one({"register": reg({"disposition": "risk-adjustment", "decision_id": "P1"})})
	d.record_reason == "unknown disposition 'risk-adjustment'"
}

test_check_decision_lapses if {
	cd := {"disposition": "risk-accepted", "decision_id": "P7", "record": {"review_by": "2026-01-01"}}
	d := one({"check_decision": cd})
	d.record_status == "lapsed"
	d.disposition == null
}

# ---- deadline and blocking ---------------------------------------------------------------
test_deadline_from_clock_start_and_rules if {
	d := one({})
	d.sla_days == 48
	d.due_ns == now + (48 * day)
}

test_past_deadline_blocks if {
	d := one({"clock": {"start_ns": now - (49 * day), "first_evaluated_ns": now - (49 * day)}})
	d.is_overdue == true
	d.block_rule == "past-deadline"
}

test_likely_overdue_inside_margin if {
	d := one({"clock": {"start_ns": now - (44 * day), "first_evaluated_ns": now}})
	d.will_be_overdue == true
}

test_maximum_period if {
	d := one({
		"epss": 0.0, "reach": object.union(base.reach, {"declared": false}),
		"clock": {"start_ns": now, "first_evaluated_ns": now - (192 * day)},
	})
	d.accepted == true
}

test_top_level_lev_irv_blocks if one({"pain": "N5"}).block_rule == "top-impact-lev-irv"

test_kev_blocks_through_a_false_positive if {
	d := one({"is_kev": true, "register": reg({"disposition": "false-positive", "decision_id": "P1"})})
	d.closed == true
	d.block_rule == "kev"
}

# VDR-TFR-KEV: the deadline is the earlier of the Class C timeframe and CISA's due date.
test_kev_timeframe_earlier_than_the_due_date_keeps_the_timeframe if {
	d := one({"is_kev": true, "kev_due_ns": now + (100 * day)})
	d.sla_days == 48
	d.due_ns == now + (48 * day)
}

test_kev_due_date_earlier_than_the_timeframe_sets_the_deadline if {
	d := one({"is_kev": true, "kev_due_ns": now + (10 * day)})
	d.sla_days == 48
	d.due_ns == now + (10 * day)
}

test_kev_without_a_due_date_keeps_the_timeframe if one({"is_kev": true, "kev_due_ns": null}).due_ns == now + (48 * day)

test_kev_past_its_due_date_is_overdue if {
	d := one({"is_kev": true, "kev_due_ns": now - day})
	d.is_overdue == true
	d.block_rule == "kev"
}

test_kev_due_date_applies_when_fully_mitigated if {
	d := one({"is_kev": true, "fully_mitigated": true, "kev_due_ns": now - day})
	d.needs_remediation == false
	d.deadline_applies == true
	d.due_ns == now - day
	d.is_overdue == true
}

test_kev_due_date_is_ignored_for_a_non_kev if one({"kev_due_ns": now + day}).due_ns == now + (48 * day)

test_kev_false_positive_has_no_deadline if {
	d := one({"is_kev": true, "kev_due_ns": now - day, "register": reg({"disposition": "false-positive", "decision_id": "P1"})})
	d.deadline_applies == false
	d.is_overdue == false
}

test_dispositioned_finding_still_has_a_deadline if {
	d := one({"register": reg({"disposition": "operational-requirement", "decision_id": "P1"})})
	d.sla_days == 48
	d.needs_remediation == true
}

# ---- FRC-CSO-FCP: the class comes from the input, never from this policy ------------------
class_b_rules := object.union(rules, {"FRR": {"VDR": {"data": {"all": {"TFR": {"VDR-TFR-PVR": {"varies_by_class": {"b": {"pain_timeframes": {
	"1": {},
	"2": cells(96, 192, 256),
	"3": cells(32, 64, 192),
	"4": cells(8, 16, 128),
	"5": cells(4, 8, 32),
}}}}}}}}}})

test_another_class_changes_the_timeframe if {
	d := triage.decisions with data.rules as class_b_rules
		with input as {
			"cert_class": "b", "now_ns": now, "today": "2026-11-03", "epss_threshold": 0.1, "margin_days": 5,
			"lev_overrides": {}, "items": [base],
		}
	d[0].sla_days == 96
}

test_a_missing_class_is_an_error if {
	es := triage.errors with data.rules as rules
		with input as {"now_ns": now, "today": "2026-11-03", "epss_threshold": 0.1, "margin_days": 5, "items": [base]}
	count(es) > 0
}

test_a_class_the_rules_lack_is_an_error if {
	es := triage.errors with data.rules as rules
		with input as {"cert_class": "d", "now_ns": now, "today": "2026-11-03", "epss_threshold": 0.1, "margin_days": 5, "items": [base]}
	count(es) > 0
}

# ---- VER-EVA-GRV: a group shares its earliest member deadline -----------------------------
older := object.union(base, {"id": "f2", "group": "CVE-1", "clock": {"start_ns": now - (40 * day), "first_evaluated_ns": now - (40 * day)}})

newer := object.union(base, {"id": "f1", "group": "CVE-1"})

test_group_members_share_the_earliest_deadline if {
	ds := run([newer, older], {})
	ds[1].due_ns == now + (8 * day)
	ds[0].due_ns == now + (8 * day)
	ds[0].group_deadline == true
	ds[1].group_deadline == false
}

test_a_group_past_its_deadline_blocks_every_member if {
	late := object.union(older, {"clock": {"start_ns": now - (49 * day), "first_evaluated_ns": now - (49 * day)}})
	ds := run([newer, late], {})
	ds[0].is_overdue == true
	ds[0].block_rule == "past-deadline"
}

test_different_groups_keep_their_own_deadlines if {
	ds := run([object.union(newer, {"group": "CVE-2"}), older], {})
	ds[0].due_ns == now + (48 * day)
	ds[0].group_deadline == false
}

test_a_false_positive_member_takes_no_group_deadline if {
	fp := object.union(newer, {"register": reg({"disposition": "false-positive", "decision_id": "P1"})})
	ds := run([fp, older], {})
	ds[0].group_deadline == false
	ds[0].is_overdue == false
}

test_a_group_never_loosens_a_deadline if {
	ds := run([newer, object.union(older, {"clock": {"start_ns": now + (10 * day), "first_evaluated_ns": now}})], {})
	ds[0].due_ns == now + (48 * day)
	ds[0].group_deadline == false
}

# ---- fail closed ---------------------------------------------------------------------------
test_off_scale_impact_is_an_error if count(errs([object.union(base, {"pain": "N7"})])) > 0

test_clean_input_has_no_errors if count(errs([base])) == 0

test_vocabulary_has_pass_within_dispositions if {
	every p in triage.vocabulary.pass {
		p in triage.vocabulary.dispositions
	}
}

# ---- pre-merge review (#479) -----------------------------------------------------------
test_wont_fix_lapses_vendor_dependency_with_its_own_reason if {
	d := one({"fix_state": "wont-fix", "register": reg({"disposition": "vendor-dependency", "decision_id": "P1"})})
	d.record_status == "invalid"
	contains(d.record_reason, "will not ship a fix")
}

test_override_never_clears_observed_exploitation if {
	d := run([object.union(base, {"exploitation": "active"})], override)[0]
	d.lev_override == null
	d.lev_basis == "exploitation-observed"
}

test_mitigation_never_clears_observed_exploitation if {
	d := one({"exploitation": "active", "mitigation": {"id": "M", "valid": true, "effect": "not-likely-exploitable"}})
	d.lev == true
}

test_observed_reachability_beats_not_reachable_mitigation if {
	d := one({
		"reach": object.union(base.reach, {"observed": true}),
		"mitigation": {"id": "M", "valid": true, "effect": "not-reachable"},
	})
	d.irv_basis == "observed"
}

# ---- a setting: the check record's precondition (REQ-LEV-9 to REQ-LEV-12) --------
setting(pre, upstream, upstream_lev) := {
	"advisory": "CKV_X", "resource": "aws_s3_bucket.b", "metrics": no_impact,
	"setting": {"check_id": "CKV_X", "precondition": pre, "upstream": upstream, "upstream_lev": upstream_lev},
}

test_setting_with_no_record_is_lev if {
	d := one(setting(null, null, []))
	d.lev == true
	d.lev_basis == "no-check-record"
}

test_setting_with_unresolved_holders_is_lev if {
	d := one(setting("credential", null, []))
	d.lev == true
	d.lev_basis == "precondition-unresolved"
}

test_setting_met_upstream_is_lev if {
	d := one(setting("credential", ["role"], ["f9"]))
	d.lev == true
	d.lev_basis == "precondition-met"
}

test_setting_with_nothing_lev_upstream_is_nlev if {
	d := one(setting("credential", ["role"], []))
	d.lev == false
	d.lev_basis == "precondition-not-met"
}

test_setting_network_on_a_reachable_component_is_the_floor if {
	d := one(object.union(setting("network", [], []), {"reach": {"observed": true, "component_id": "c", "is_package": false, "declared": true}}))
	d.lev == true
	d.lev_basis == "floor-network-precondition"
}

test_setting_network_unreachable_and_unresolved_is_lev if {
	d := one(object.union(setting("network", null, []), {"reach": {"observed": false, "component_id": "c", "is_package": false, "declared": false}}))
	d.lev_basis == "precondition-unresolved"
}

test_setting_fully_mitigated_first if {
	d := one(object.union(setting("credential", ["role"], ["f9"]), {"fully_mitigated": true}))
	d.lev == false
	d.lev_basis == "fully-mitigated"
}

test_setting_exploitation_observed_before_the_record if {
	d := one(object.union(setting("credential", ["role"], []), {"exploitation": "active"}))
	d.lev_basis == "exploitation-observed"
}

setting_override := {"o1": {
	"advisory": "CKV_X", "selector": "*", "lev": false, "review_by": "2027-01-01",
	"justification": "j", "decided_by": "x", "decided_on": "2026-01-01",
}}

test_an_override_never_clears_the_network_floor if {
	item := object.union(object.union(base, setting("network", [], [])), {"reach": {"observed": true, "component_id": "c", "is_package": false, "declared": true}})
	d := run([item], setting_override)[0]
	d.lev_basis == "floor-network-precondition"
}

test_an_override_applies_before_the_record if {
	d := run([object.union(base, setting(null, null, []))], setting_override)[0]
	d.lev == false
	d.lev_basis == "override"
}
