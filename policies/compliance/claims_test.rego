# Unit tests for policies/compliance/claims.rego. Each known-bad record must
# produce exactly the denial it is named for; each honest record none.
package compliance.claims_test

import data.compliance.claims

op := "Sam Aydlette"

signoff := {"by": op, "on": "2026-11-07"}

ok_ev := {"kind": "test", "ref": "tests/test_x.py::test_y", "resolves": true, "why": ""}

bad_ev := {"kind": "step", "ref": "deploy-with-opa.yml#Gone", "resolves": false, "why": "no step named 'Gone'"}

open_gap := {"missing": "m", "risk": "k", "plan": "p", "until": {"kind": "artifact", "ref": ".well-known/x.json"}, "closed": false}

closed_gap := object.union(open_gap, {"closed": true})

denies(rec) := {d.why | some d in claims.deny with input as {"operator": op, "records": [rec]}}

denies_ksi(rec, short) := {d.why | some d in claims.deny with input as {"operator": op, "records": [rec], "ksi_short": short}}

# --- honest records pass -----------------------------------------------------

test_implemented_with_resolving_evidence if {
	count(denies({"frr_id": "A", "status": "Implemented", "evidence": [ok_ev]})) == 0
}

test_not_demonstrated_saying_what_is_missing if {
	count(denies({"frr_id": "A", "status": "Not Demonstrated", "gaps": [open_gap]})) == 0
}

partial_rec := {
	"frr_id": "A", "status": "Partially Implemented", "evidence": [ok_ev],
	"partial": {"met": "m", "by": "TBD"}, "gaps": [open_gap],
	"proposal": signoff, "approval": signoff,
}

test_approved_partially_implemented_with_evidence_and_a_plan if {
	count(denies(partial_rec)) == 0
}

test_partially_implemented_without_evidence if {
	denies(object.remove(partial_rec, ["evidence"])) == {"Partially Implemented without evidence"}
}

test_partially_implemented_without_saying_what_is_met if {
	rec := object.union(object.remove(partial_rec, ["partial"]), {"partial": {"by": "TBD"}})
	denies(rec) == {"Partially Implemented without met"}
}

test_partially_implemented_waits_on_the_operator if {
	denies(object.remove(partial_rec, ["approval"])) == {"Partially Implemented not approved by the operator"}
}

test_approved_impractical if {
	rec := {
		"frr_id": "A", "status": "Impractical",
		"impractical": {"reasons": ["no-budget", "one-person"], "why": "w", "cost": "$X a year"},
		"proposal": signoff, "approval": signoff,
	}
	count(denies(rec)) == 0
}

test_approved_not_applicable if {
	rec := {"frr_id": "A", "status": "Not Applicable", "not_applicable": "no application is made", "proposal": signoff, "approval": signoff}
	count(denies(rec)) == 0
}

test_two_methods_rule_with_no_short_ksi if {
	count(denies_ksi({"frr_id": "FRC-CSX-VVK", "status": "Implemented", "evidence": [ok_ev]}, [])) == 0
}

# --- known-bad records fail --------------------------------------------------

test_implemented_without_evidence if {
	"Implemented without evidence" in denies({"frr_id": "A", "status": "Implemented"})
}

test_implemented_with_a_scope_cut_block if {
	"Implemented with a not_applicable block" in denies({"frr_id": "A", "status": "Implemented", "evidence": [ok_ev], "not_applicable": "x"})
}

test_unresolved_evidence_on_any_status if {
	denies({"frr_id": "A", "status": "Not Demonstrated", "gaps": [open_gap], "evidence": [bad_ev]}) == {"step evidence \"deploy-with-opa.yml#Gone\" does not resolve: no step named 'Gone'"}
}

test_two_methods_rule_without_a_count if {
	"Implemented, but no KSI method count was supplied to check it against" in denies({"frr_id": "FRC-CSX-VVK", "status": "Implemented", "evidence": [ok_ev]})
}

test_two_methods_rule_with_short_ksis if {
	"Implemented, but 2 KSI(s) have fewer than two automated methods: KSI-A, KSI-B" in denies_ksi({"frr_id": "FRC-CSX-VVK", "status": "Implemented", "evidence": [ok_ev]}, ["KSI-B", "KSI-A"])
}

test_not_demonstrated_silent if {
	"Not Demonstrated without a gap, and not put up for review" in denies({"frr_id": "A", "status": "Not Demonstrated"})
}

test_impractical_without_block if {
	"Impractical without an impractical block" in denies({"frr_id": "A", "status": "Impractical", "proposal": signoff, "approval": signoff})
}

test_impractical_without_reason if {
	"Impractical without a reason" in denies({"frr_id": "A", "status": "Impractical", "impractical": {"reasons": [], "why": "w"}, "proposal": signoff, "approval": signoff})
}

test_impractical_unknown_reason if {
	d := denies({"frr_id": "A", "status": "Impractical", "impractical": {"reasons": ["too-hard"], "why": "w"}, "proposal": signoff, "approval": signoff})
	d == {"Impractical reason \"too-hard\" is not one of [\"no-budget\", \"no-outside-party\", \"one-person\"]"}
}

test_no_budget_without_cost if {
	"Impractical for no-budget without naming the cost" in denies({"frr_id": "A", "status": "Impractical", "impractical": {"reasons": ["no-budget"], "why": "w"}, "proposal": signoff, "approval": signoff})
}

test_impractical_without_why if {
	"Impractical without saying why one engineer cannot meet it" in denies({"frr_id": "A", "status": "Impractical", "impractical": {"reasons": ["one-person"]}, "proposal": signoff, "approval": signoff})
}

test_not_applicable_silent if {
	"Not Applicable without naming the missing trigger" in denies({"frr_id": "A", "status": "Not Applicable", "proposal": signoff, "approval": signoff})
}

test_not_applicable_because_proof_of_concept if {
	"Not Applicable because it is a proof of concept: name the missing trigger" in denies({"frr_id": "A", "status": "Not Applicable", "not_applicable": "This is a Proof-of-Concept.", "proposal": signoff, "approval": signoff})
}

test_scope_cut_without_proposal if {
	"Not Applicable without a proposal (who proposed it, when)" in denies({"frr_id": "A", "status": "Not Applicable", "not_applicable": "x", "approval": signoff})
}

test_scope_cut_awaiting_the_operator if {
	denies({"frr_id": "A", "status": "Impractical", "impractical": {"reasons": ["one-person"], "why": "w"}, "proposal": signoff}) == {"Impractical not approved by the operator"}
}

test_approved_by_someone_else if {
	"approved by \"An Agent\": only the operator approves" in denies({"frr_id": "A", "status": "Not Applicable", "not_applicable": "x", "proposal": signoff, "approval": {"by": "An Agent", "on": "2026-11-07"}})
}

test_approval_on_an_implemented_record if {
	"an approval on a record whose status is Implemented" in denies({"frr_id": "A", "status": "Implemented", "evidence": [ok_ev], "approval": signoff})
}

acc := {"by": op, "on": "2026-11-09", "review_by": "2027-11-09"}

test_an_accepted_gap_is_supported if {
	count(denies({"frr_id": "A", "status": "Not Demonstrated", "gaps": [open_gap], "acceptance": acc})) == 0
}

test_only_the_operator_accepts_a_gap if {
	"accepted by \"An Agent\": only the operator accepts a gap" in denies({"frr_id": "A", "status": "Not Demonstrated", "gaps": [open_gap], "acceptance": object.union(acc, {"by": "An Agent"})})
}

test_acceptance_is_for_not_demonstrated_only if {
	"an acceptance on a record whose status is Implemented" in denies({"frr_id": "A", "status": "Implemented", "evidence": [ok_ev], "acceptance": acc})
}

# --- gaps ---------------------------------------------------------------------

nd(gaps) := {"frr_id": "A", "status": "Not Demonstrated", "gaps": gaps}

retire := "says artifact \".well-known/x.json\" is missing, and it exists now: retire that gap"

test_a_gap_that_is_closed_is_denied if {
	denies(nd([closed_gap])) == {retire}
	denies(object.union(partial_rec, {"gaps": [open_gap, closed_gap]})) == {retire}
}

test_published_evidence_closes_a_gap_without_stopping_a_deploy if {
	count(denies(nd([object.union(closed_gap, {"until": {"kind": "published"}})]))) == 0
}

test_no_gap_left_needs_a_review if {
	denies(nd([])) == {"Not Demonstrated without a gap, and not put up for review"}
	count(denies(object.union(nd([]), {"review": {"proposed": "Implemented"}}))) == 0
	denies(object.union(nd([open_gap]), {"review": {"proposed": "Implemented"}})) == {"put up for review with a gap still listed"}
}

test_what_is_built_needs_evidence if {
	rec := object.union(nd([open_gap]), {"built": "b"})
	denies(rec) == {"says what is built without evidence"}
	count(denies(object.union(rec, {"evidence": [ok_ev]}))) == 0
}

test_two_methods_rule_is_rechecked_when_no_ksi_is_short if {
	rec := object.union(nd([open_gap]), {"frr_id": "FRC-CSX-VVK"})
	denies_ksi(rec, []) == {"every KSI now has two automated methods: recheck this record"}
	count(denies_ksi(rec, ["KSI-CNA-RNT"])) == 0
	count(denies(rec)) == 0
}

# --- a KSI's gaps -------------------------------------------------------------

ksi(status, registered, gaps) := {d.why |
	some d in claims.deny with input as {"operator": op, "records": [], "ksis": [{"ksi_id": "K", "status": status, "registered": registered, "gaps": gaps}]}
}

method(ref, done) := {"missing": "m", "until": {"kind": "method", "ref": ref}, "closed": done}

test_a_ksi_names_every_method_it_lacks if {
	count(ksi("Not Demonstrated", 0, [method("check:a", false), method("check:b", false)])) == 0
	ksi("Not Demonstrated", 0, [method("check:a", false)]) == {"has 0 automated method(s) and names 1 more to build; Class C needs two"}
	ksi("", 1, []) == {"has 1 automated method(s) and names 0 more to build; Class C needs two"}
	count(ksi("", 2, [])) == 0
	count(ksi("Impractical", 0, [])) == 0
}

test_a_ksi_method_that_is_built_is_denied if {
	"says method \"check:a\" is missing, and it exists now: retire that gap" in ksi("Not Demonstrated", 1, [method("check:a", true), method("check:b", false)])
}

test_a_partial_ksi_without_a_gap_is_denied if {
	ksi("Partially Implemented", 2, []) == {"Partially Implemented without a gap"}
}
