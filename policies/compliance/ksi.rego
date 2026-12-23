# =============================================================================
# KSI AUTOMATED METHODS (policy as code; FRC-CSX-VVK)
# =============================================================================
# How many automated methods test each Key Security Indicator, and the status
# that follows. Class C needs at least two per KSI. scripts/_ksi_methods.py
# collects the facts; this module decides; scripts/build-sdr.py publishes.
#
# A method is a mechanism at a stage. The same check run before deploy (plan)
# and again against production (live) counts twice (operator's decision,
# 2026-11-06 and 2026-11-07), but only where it really ran:
#
#   OPA rule   counts for each KSI in its custom.ksi_ids, at a stage, when that
#              stage evaluated a resource of a type in custom.resource_types
#              (`*` any). It passes there when it reported no violation on any
#              such resource and could judge every one. A resource whose
#              settings could not be read, or an input the policy could not
#              use, leaves the rule unjudged there: no credit, no failure, and
#              a finding. runtime_only rules count at live only,
#              and plan_only rules at plan only.
#   check      every other mechanism (data/ksi-methods.json), at the stages
#              the collector observed it: ran, and passed or not.
#
# Status per KSI:
#   Not Applicable         an approved entry in data/ksi-applicability.json
#   Implemented            two or more passing methods and none failing, and no
#                          approved Partially Implemented entry there
#   Impractical            otherwise, with an approved Impractical entry there; it
#                          is not met, and it stays short of two methods
#                          (FRC-CSX-VVK)
#   Partially Implemented  otherwise, when no method fails and either exactly one
#                          passes, or an approved Partially Implemented entry
#                          says the passing methods test less than the KSI asks.
#                          Not met. Its plan to Implemented comes from that
#                          entry; without an approved one, a finding says so
#   Not Demonstrated       otherwise; `failing` lists any method that ran and
#                          failed
#
# Entry point: data.compliance.ksi.result = {"ksis": {id: {...}}, "short": [...],
# "findings": [...]}
# =============================================================================

package compliance.ksi

stages := {"plan", "live", "deploy", "nightly"}

types_match(rule, _) if "*" in rule.resource_types

types_match(rule, tf_type) if tf_type in rule.resource_types

rule_stages(rule) := {"live"} if rule.runtime_only

rule_stages(rule) := {"plan"} if {
	not rule.runtime_only
	plan_only(rule)
}

rule_stages(rule) := {"plan", "live"} if {
	not rule.runtime_only
	not plan_only(rule)
}

plan_only(rule) if rule.plan_only

# One OPA-rule method per (rule, stage) that evaluated a matching resource.
opa_methods contains m if {
	some rule in input.rules
	some stage in rule_stages(rule)
	some o in input.observations
	o.stage == stage
	types_match(rule, o.tf_type)
	m := {
		"method": sprintf("opa:%s", [rule.id]),
		"stage": stage,
		"ksis": rule.ksi_ids,
		"passed": opa_passed(rule, stage),
	}
}

default opa_passed(_, _) := false

opa_passed(rule, stage) if {
	not opa_fired(rule, stage)
	not opa_unjudged(rule, stage)
}

opa_fired(rule, stage) if {
	some o in input.observations
	o.stage == stage
	types_match(rule, o.tf_type)
	rule.id in o.violation_ids
}

# What the gate reports when it could not judge a resource
# (infrastructure/policy/gate.rego). The report names the resource, not the
# rules it silenced, so every rule on that resource's type is unjudged.
could_not_judge := {"resource_read_error", "config_error", "input_error"}

opa_unjudged(rule, stage) if {
	not opa_fired(rule, stage)
	some o in input.observations
	o.stage == stage
	types_match(rule, o.tf_type)
	some id in o.violation_ids
	id in could_not_judge
}

check_methods contains m if {
	some c in input.checks
	c.ran
	c.stage in stages
	m := {
		"method": sprintf("check:%s", [c.key]),
		"stage": c.stage,
		"ksis": c.ksis,
		"passed": c.passed,
	}
}

methods := opa_methods | check_methods

approved_na(id) if {
	some a in input.not_applicable
	a.ksi_id == id
	a.approved
}

approved_impractical(id) if {
	some a in object.get(input, "impractical", [])
	a.ksi_id == id
	a.approved
}

methods_for(id) := sort([{"method": m.method, "stage": m.stage, "passed": m.passed} |
	some m in methods
	id in m.ksis
])

passing(id) := count([m | some m in methods_for(id); m.passed])

unjudged(id) := sort([sprintf("opa:%s@%s", [rule.id, stage]) |
	some rule in input.rules
	id in rule.ksi_ids
	some stage in rule_stages(rule)
	opa_unjudged(rule, stage)
])

failing(id) := [name |
	some m in methods_for(id)
	not m.passed
	name := sprintf("%s@%s", [m.method, m.stage])
	not name in unjudged(id)
]

status(id) := "Not Applicable" if approved_na(id)

status(id) := "Implemented" if {
	not approved_na(id)
	implemented(id)
}

status(id) := "Impractical" if {
	not approved_na(id)
	not implemented(id)
	approved_impractical(id)
}

status(id) := "Partially Implemented" if {
	not approved_na(id)
	not approved_impractical(id)
	partial(id)
}

status(id) := "Not Demonstrated" if {
	not approved_na(id)
	not implemented(id)
	not approved_impractical(id)
	not partial(id)
}

# A real mechanism covers part of the KSI: one method passes, or more pass but
# an approved entry says they test less than the KSI asks. A failing method
# rules it out.
partial(id) if {
	not implemented(id)
	count(failing(id)) == 0
	passing(id) == 1
}

partial(id) if {
	not implemented(id)
	count(failing(id)) == 0
	passing(id) >= 1
	approved_partial(id)
}

implemented(id) if {
	passing(id) >= 2
	count(failing(id)) == 0
	not approved_partial(id)
}

# An approved Partially Implemented entry: what is met, what is missing, the
# plan to Implemented and its date (or TBD). It holds a KSI short of
# Implemented however many methods pass, until a person removes it.
approved_partial(id) if {
	some a in object.get(input, "partial", [])
	a.ksi_id == id
	a.approved
}

ksis := {id: {
	"status": status(id),
	"methods": methods_for(id),
	"passing": passing(id),
	"failing": failing(id),
	"unjudged": unjudged(id),
} |
	some id in input.ksis
}

# In-scope KSIs short of two passing methods (claims.rego checks FRC-CSX-VVK
# against this list).
short := sort([id |
	some id in input.ksis
	not approved_na(id)
	passing(id) < 2
])

# Anything that could not be verified is a finding, never a quiet loss of
# credit: a check that did not run, a rule with nothing to evaluate at a stage
# (an inventory gap), a rule that could not judge a resource, and a method that
# ran and failed.
findings contains {
	"kind": "not-run",
	"method": sprintf("check:%s", [c.key]),
	"stage": c.stage,
	"ksis": c.ksis,
	"why": object.get(c, "why", "did not run"),
} if {
	some c in input.checks
	not c.ran
}

findings contains {
	"kind": "no-evaluation",
	"method": sprintf("opa:%s", [rule.id]),
	"stage": stage,
	"ksis": rule.ksi_ids,
	"why": "no resource of its types was evaluated at this stage",
} if {
	some rule in input.rules
	count(rule.resource_types) > 0
	some stage in rule_stages(rule)
	not evaluated(rule, stage)
}

findings contains {
	"kind": "failed",
	"method": m.method,
	"stage": m.stage,
	"ksis": m.ksis,
	"why": "ran and did not pass",
} if {
	some m in methods
	not m.passed
	not sprintf("%s@%s", [m.method, m.stage]) in unjudged_methods
}

unjudged_methods := {sprintf("opa:%s@%s", [rule.id, stage]) |
	some rule in input.rules
	some stage in rule_stages(rule)
	opa_unjudged(rule, stage)
}

findings contains {
	"kind": "unjudged",
	"method": sprintf("opa:%s", [rule.id]),
	"stage": stage,
	"ksis": rule.ksi_ids,
	"why": "a resource of its types could not be read or judged",
} if {
	some rule in input.rules
	some stage in rule_stages(rule)
	opa_unjudged(rule, stage)
}

findings contains {
	"kind": "no-plan",
	"method": "",
	"stage": "",
	"ksis": [id],
	"why": "Partially Implemented with no approved plan to Implemented",
} if {
	some id in input.ksis
	status(id) == "Partially Implemented"
	not approved_partial(id)
}

evaluated(rule, stage) if {
	some o in input.observations
	o.stage == stage
	types_match(rule, o.tf_type)
}

result := {"ksis": ksis, "short": short, "findings": sort(findings)}
