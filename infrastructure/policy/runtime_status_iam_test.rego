package runtime_status_iam_test

import data.policy.terraform.runtime_status as rs

# As in runtime_status_test.rego: a healthy resource passes, and the one bad
# fact named in each test fails with that rule's id.

good := {
	"aws_iam_role": {
		"trust_policy_sha256": "a", "expected_trust_policy_sha256": "a",
		"unlisted_inline_policies": [], "missing_inline_policies": [],
		"unlisted_managed_policies": [], "missing_managed_policies": [],
	},
	"aws_iam_role_policy": {"policy_sha256": "b", "expected_policy_sha256": "b"},
	"aws_iam_policy": {"policy_sha256": "c", "expected_policy_sha256": "c"},
	"aws_iam_user": {
		"direct_policies": [], "console_access": true, "mfa_devices": 1,
		"active_access_keys": 1, "inactive_access_keys": 1, "oldest_active_key_days": 90,
	},
	"aws_iam_group": {
		"inline_policy_count": 2, "expected_inline_policy_count": 2,
		"unlisted_managed_policies": [], "missing_managed_policies": [],
	},
	"aws_account": {"root_mfa_enabled": true, "root_access_keys": 0, "password_min_length": 14},
	"aws_iam_openid_connect_provider": {"url": "token.actions.githubusercontent.com", "client_ids": ["sts.amazonaws.com"]},
	"aws_accessanalyzer_analyzer": {"status": "ACTIVE"},
	"aws_guardduty_detector": {"status": "ENABLED"},
	"aws_securityhub_account": {"hub_enabled": true, "standards_statuses": ["READY"]},
}

res(t, patch) := {"resource": object.union_n([{"type": t, "name": "x"}, good[t], patch])}

# regal ignore:with-outside-test-context
ids(t, patch) := {v.id | some v in rs.violations with input as res(t, patch)}

test_every_healthy_resource_passes if {
	every t, _ in good {
		count(ids(t, {})) == 0
	}
}

test_trust_policy_changed if "iam_trust_policy_drift" in ids("aws_iam_role", {"trust_policy_sha256": "z"})

test_trust_policy_unhashed_fails_closed if {
	"iam_trust_policy_drift" in ids("aws_iam_role", {"expected_trust_policy_sha256": null})
}

test_trust_policy_unread_is_unassessed if {
	count(ids("aws_iam_role", {"trust_policy_sha256": "z", "read_errors": ["trust_policy"]})) == 0
}

test_inline_policy_changed if "iam_policy_drift" in ids("aws_iam_role_policy", {"policy_sha256": "z"})

test_managed_policy_changed if "iam_policy_drift" in ids("aws_iam_policy", {"policy_sha256": null})

test_role_gains_inline_policy if {
	"iam_role_policy_set_drift" in ids("aws_iam_role", {"unlisted_inline_policies": ["extra"]})
}

test_role_loses_managed_policy if {
	"iam_role_policy_set_drift" in ids("aws_iam_role", {"missing_managed_policies": ["ReadOnlyAccess"]})
}

test_user_with_own_policy if {
	"iam_user_direct_policy" in ids("aws_iam_user", {"direct_policies": ["AdministratorAccess"]})
}

test_group_gains_inline_policy if "iam_group_policy_set_drift" in ids("aws_iam_group", {"inline_policy_count": 3})

test_group_gains_managed_policy if {
	"iam_group_policy_set_drift" in ids("aws_iam_group", {"unlisted_managed_policies": ["IAMFullAccess"]})
}

test_console_user_without_mfa if "iam_user_console_without_mfa" in ids("aws_iam_user", {"mfa_devices": 0})

test_api_only_user_needs_no_mfa if count(ids("aws_iam_user", {"console_access": false, "mfa_devices": 0})) == 0

test_unknown_console_access_fails_closed if {
	"iam_user_console_without_mfa" in ids("aws_iam_user", {"console_access": null, "mfa_devices": 0})
}

machine_key := "iam_machine_user_access_key_overdue"

person_key := "iam_user_access_key_overdue"

test_machine_key_past_the_window if ids("aws_iam_user", {"oldest_active_key_days": 91}) == {machine_key}

test_operator_key_past_the_window_is_not_a_machine_finding if {
	ids("aws_iam_user", {"name": "operator", "oldest_active_key_days": 91}) == {person_key}
}

test_active_key_of_unknown_age_fails_closed if {
	ids("aws_iam_user", {"oldest_active_key_days": null}) == {machine_key}
	ids("aws_iam_user", {"name": "operator", "oldest_active_key_days": null}) == {person_key}
}

test_unknown_key_count_fails_closed if {
	ids("aws_iam_user", {"active_access_keys": null, "oldest_active_key_days": null}) == {machine_key}
}

test_no_active_key_is_not_judged if {
	count(ids("aws_iam_user", {"active_access_keys": 0, "oldest_active_key_days": null})) == 0
}

test_unread_keys_are_unassessed if {
	count(ids("aws_iam_user", {"active_access_keys": null, "read_errors": ["access_keys"]})) == 0
}

test_root_without_mfa if "root_mfa_disabled" in ids("aws_account", {"root_mfa_enabled": false})

test_root_with_keys if "root_access_keys_present" in ids("aws_account", {"root_access_keys": 1})

test_root_keys_unknown_fails_closed if "root_access_keys_present" in ids("aws_account", {"root_access_keys": null})

test_short_passwords if "password_policy_weak" in ids("aws_account", {"password_min_length": 8})

test_no_password_policy if "password_policy_weak" in ids("aws_account", {"password_min_length": null})

test_oidc_extra_audience if {
	"oidc_provider_unexpected" in ids("aws_iam_openid_connect_provider", {"client_ids": ["sts.amazonaws.com", "x"]})
}

test_oidc_other_issuer if "oidc_provider_unexpected" in ids("aws_iam_openid_connect_provider", {"url": "example.com"})

test_analyzer_inactive if "access_analyzer_inactive" in ids("aws_accessanalyzer_analyzer", {"status": "DISABLED"})

test_guardduty_suspended if "guardduty_disabled" in ids("aws_guardduty_detector", {"status": "DISABLED"})

test_security_hub_off if "security_hub_not_ready" in ids("aws_securityhub_account", {"hub_enabled": false})

test_security_hub_standard_failed if {
	"security_hub_not_ready" in ids("aws_securityhub_account", {"standards_statuses": ["READY", "FAILED"]})
}

test_security_hub_without_standards if {
	"security_hub_not_ready" in ids("aws_securityhub_account", {"standards_statuses": []})
}
