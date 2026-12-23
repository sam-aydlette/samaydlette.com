# =============================================================================
# LIVE STATUS OF IAM, THE ACCOUNT AND THE SECURITY SERVICES (VDR-TFR-MVX)
# =============================================================================
# The rest of package policy.terraform.runtime_status (runtime_status.rego
# holds the shared helpers). Facts come from infrastructure/lambda/status.js;
# read_errors works as described there. Policy hashes are taken over the
# normalized document on both sides (scripts/build-ksi-signal.py
# policy_sha256 and status.js policySha256), so a reformatted but equivalent
# policy is not drift.
# =============================================================================

package policy.terraform.runtime_status

import data.policy.gate

# Shortest password the account's password policy may allow (AWS Foundational
# Security Best Practices IAM.15; infrastructure/bootstrap/main.tf sets 14).
password_min_length := 14

# Longest an IAM user's active access key may stay in use before the operator
# replaces it. IAM cannot rotate a key itself. Operator decision, 2026-12-23.
# data/secure-configuration.json (access-key-age) publishes the same number.
access_key_max_age_days := 90

# The IAM users that are a person, by Terraform resource name. Every other user
# is treated as a machine, so a new one falls under the non-user rule until it
# is listed here.
people := {"operator"}

# The only audience the GitHub OIDC provider may accept: AWS STS.
oidc_audiences := ["sts.amazonaws.com"]

oidc_host := "token.actions.githubusercontent.com"

# The role facts that name policies added or removed outside Terraform.
role_policy_lists := [
	"unlisted_inline_policies", "missing_inline_policies",
	"unlisted_managed_policies", "missing_managed_policies",
]

# A sha256 that is missing on either side never matches.
hash_differs(live_hash, expected) if {
	not is_string(live_hash)
} else if {
	not is_string(expected)
} else if {
	live_hash != expected
}

nonempty(r, k) if count(object.get(r, k, [])) > 0

group_policy_drift(r) if {
	object.get(r, "inline_policy_count", null) != object.get(r, "expected_inline_policy_count", null)
}

group_policy_drift(r) if nonempty(r, "unlisted_managed_policies")

group_policy_drift(r) if nonempty(r, "missing_managed_policies")

oidc_unexpected(r) if object.get(r, "client_ids", null) != oidc_audiences

oidc_unexpected(r) if object.get(r, "url", null) != oidc_host

# Fails closed: only a known count of zero means there is no key to judge, and an
# unknown age is overdue.
access_key_overdue(r) if {
	object.get(r, "active_access_keys", null) != 0
	not number_at_most(object.get(r, "oldest_active_key_days", null), access_key_max_age_days)
}

security_hub_ready(r) if {
	r.hub_enabled == true
	count(r.standards_statuses) > 0
	every s in r.standards_statuses {
		s == "READY"
	}
}

# METADATA
# title: An IAM role's trust policy matches the inventory
# description: Who may assume a role is part of the reviewed configuration; a changed trust policy is unreviewed access.
# custom:
#   id: iam_trust_policy_drift
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-ELP, KSI-SVC-ACM]
#   resource_types: [aws_iam_role]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_role")
	gate.attribute_read_ok(r, "trust_policy")
	hash_differs(object.get(r, "trust_policy_sha256", null), object.get(r, "expected_trust_policy_sha256", null))
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Role %s trust policy differs from the inventory", [gate.address_of(r)]),
	)
}

# METADATA
# title: An IAM policy document matches the inventory
# description: A policy changed outside Terraform grants access nobody reviewed.
# custom:
#   id: iam_policy_drift
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-ELP, KSI-SVC-ACM]
#   resource_types: [aws_iam_role_policy, aws_iam_policy]
#   runtime_only: true
violations contains violation if {
	some t in ["aws_iam_role_policy", "aws_iam_policy"]
	r := live(t)
	gate.attribute_read_ok(r, "policy")
	hash_differs(object.get(r, "policy_sha256", null), object.get(r, "expected_policy_sha256", null))
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Policy %s differs from the inventory", [gate.address_of(r)]),
	)
}

# METADATA
# title: An IAM role carries exactly the policies the inventory lists
# description: A policy added to or removed from a role outside Terraform changes its access unreviewed.
# custom:
#   id: iam_role_policy_set_drift
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-ELP]
#   resource_types: [aws_iam_role]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_role")
	gate.attribute_read_ok(r, "policies")
	some k in role_policy_lists
	nonempty(r, k)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Role %s: %s %s", [gate.address_of(r), k, concat(", ", r[k])]),
	)
}

# METADATA
# title: An IAM user holds no policy of its own
# description: Users take their access from groups; a policy on the user bypasses the group's review.
# custom:
#   id: iam_user_direct_policy
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-IAM-ELP]
#   resource_types: [aws_iam_user]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_user")
	gate.attribute_read_ok(r, "policies")
	nonempty(r, "direct_policies")
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("User %s has policies of its own: %s", [gate.address_of(r), concat(", ", r.direct_policies)]),
	)
}

# METADATA
# title: An IAM group carries exactly the policies the inventory lists
# description: A policy added to or removed from a group outside Terraform changes every member's access unreviewed.
# custom:
#   id: iam_group_policy_set_drift
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-ELP]
#   resource_types: [aws_iam_group]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_group")
	gate.attribute_read_ok(r, "policies")
	group_policy_drift(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Group %s policies differ from the inventory", [gate.address_of(r)]),
	)
}

# METADATA
# title: An IAM user who can sign in to the console has MFA
# description: A console password without a second factor is one phished secret away from access.
# custom:
#   id: iam_user_console_without_mfa
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-APM]
#   resource_types: [aws_iam_user]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_user")
	gate.attribute_read_ok(r, "mfa")
	object.get(r, "console_access", null) != false
	not number_at_least(object.get(r, "mfa_devices", null), 1)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("User %s can sign in to the console without MFA", [gate.address_of(r)]),
	)
}

# METADATA
# title: A person's access key is replaced within the rotation window
# description: >-
#   A long-lived key that leaks stays usable until someone replaces it. An active key of unknown age fails.
#   Inactive keys cannot sign a request, so they are counted in the settings export and not judged.
# custom:
#   id: iam_user_access_key_overdue
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_iam_user]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_user")
	gate.attribute_read_ok(r, "access_keys")
	r.name in people
	access_key_overdue(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"User %s has an active access key %s days old; the rotation window is %d days",
			[gate.address_of(r), json.marshal(object.get(r, "oldest_active_key_days", null)), access_key_max_age_days],
		),
	)
}

# METADATA
# title: A machine user's access key is replaced within the rotation window
# description: >-
#   As iam_user_access_key_overdue, for users that are not a person: the key is how the machine
#   authenticates, so its age also bears on non-user authentication.
# custom:
#   id: iam_machine_user_access_key_overdue
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-IAM-SNU, KSI-SVC-ASM]
#   resource_types: [aws_iam_user]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_user")
	gate.attribute_read_ok(r, "access_keys")
	not r.name in people
	access_key_overdue(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Machine user %s has an active access key %s days old; the rotation window is %d days",
			[gate.address_of(r), json.marshal(object.get(r, "oldest_active_key_days", null)), access_key_max_age_days],
		),
	)
}

# METADATA
# title: The account root user has MFA
# description: The root user can do anything in the account, so it needs a second factor.
# custom:
#   id: root_mfa_disabled
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-APM]
#   resource_types: [aws_account]
#   runtime_only: true
violations contains violation if {
	r := live("aws_account")
	gate.attribute_read_ok(r, "root")
	object.get(r, "root_mfa_enabled", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		r.name,
		"The account root user has no MFA",
	)
}

# METADATA
# title: The account root user has no access keys
# description: A root access key is an unrestricted, long-lived credential.
# custom:
#   id: root_access_keys_present
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-ELP]
#   resource_types: [aws_account]
#   runtime_only: true
violations contains violation if {
	r := live("aws_account")
	gate.attribute_read_ok(r, "root")
	not number_at_most(object.get(r, "root_access_keys", null), 0)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		r.name,
		"The account root user has access keys",
	)
}

# METADATA
# title: The account password policy requires long passwords
# description: Without a password policy, IAM accepts short passwords for console users.
# custom:
#   id: password_policy_weak
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-IAM-APM]
#   resource_types: [aws_account]
#   runtime_only: true
violations contains violation if {
	r := live("aws_account")
	gate.attribute_read_ok(r, "password_policy")
	not number_at_least(object.get(r, "password_min_length", null), password_min_length)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		r.name,
		sprintf("The account password policy allows passwords shorter than %s", [json.marshal(password_min_length)]),
	)
}

# METADATA
# title: The GitHub OIDC provider accepts only AWS STS as audience
# description: Another audience would let tokens minted for other services assume the deploy roles.
# custom:
#   id: oidc_provider_unexpected
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-IAM-SNU]
#   resource_types: [aws_iam_openid_connect_provider]
#   runtime_only: true
violations contains violation if {
	r := live("aws_iam_openid_connect_provider")
	gate.attribute_read_ok(r, "config")
	oidc_unexpected(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("OIDC provider %s does not match the expected issuer and audience", [gate.address_of(r)]),
	)
}

# METADATA
# title: IAM Access Analyzer is active
# description: The analyzer reports resources reachable from outside the account; inactive, it reports nothing.
# custom:
#   id: access_analyzer_inactive
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-CNA-EIS]
#   resource_types: [aws_accessanalyzer_analyzer]
#   runtime_only: true
violations contains violation if {
	r := live("aws_accessanalyzer_analyzer")
	gate.attribute_read_ok(r, "status")
	object.get(r, "status", null) != "ACTIVE"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Access Analyzer %s is not active", [gate.address_of(r)]),
	)
}

# METADATA
# title: GuardDuty is enabled
# description: A suspended detector reports no threats.
# custom:
#   id: guardduty_disabled
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-CNA-EIS]
#   resource_types: [aws_guardduty_detector]
#   runtime_only: true
violations contains violation if {
	r := live("aws_guardduty_detector")
	gate.attribute_read_ok(r, "status")
	object.get(r, "status", null) != "ENABLED"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("GuardDuty detector %s is not enabled", [gate.address_of(r)]),
	)
}

# METADATA
# title: Security Hub is on and its standards are ready
# description: Security Hub checks the account against its standards only while the hub and each standard are on.
# custom:
#   id: security_hub_not_ready
#   category: infrastructure
#   severity: MEDIUM
#   ksi_ids: [KSI-CNA-EIS]
#   resource_types: [aws_securityhub_account]
#   runtime_only: true
violations contains violation if {
	r := live("aws_securityhub_account")
	gate.attribute_read_ok(r, "status")
	gate.attribute_read_ok(r, "standards")
	not security_hub_ready(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Security Hub %s is off or a standard is not ready", [gate.address_of(r)]),
	)
}
