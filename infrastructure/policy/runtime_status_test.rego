package runtime_status_test

import data.policy.terraform.runtime_status as rs

# Every rule: a healthy live resource passes, and the one bad fact named in the
# test fails with that rule's id. A fact listed in read_errors raises no finding
# here (gate.rego reports it as resource_read_error instead).

good := {
	"aws_lambda_function": {
		"state": "Active", "last_update_status": "Successful",
		"runtime": "nodejs22.x", "expected_runtime": "nodejs22.x",
	},
	"aws_cloudwatch_log_group": {"retention_in_days": 365, "kms_key_id": "key"},
	"aws_cloudwatch_metric_alarm": {"actions_enabled": true, "alarm_action_count": 1},
	"aws_cloudwatch_event_rule": {"state": "ENABLED"},
	"aws_sns_topic": {"kms_master_key_id": "key", "subscriptions_confirmed": 1},
	"aws_sqs_queue": {"encrypted": true, "dead_letter_for": ["fn"], "messages": 0},
	"aws_dynamodb_table": {"table_status": "ACTIVE", "pitr_status": "ENABLED"},
	"aws_apigatewayv2_api": {"stages": [{"name": "$default", "access_log": true}]},
	"aws_cognito_user_pool": {"mfa_configuration": "ON", "deletion_protection": "ACTIVE"},
	"aws_kms_key": {"key_state": "Enabled", "key_spec": "SYMMETRIC_DEFAULT", "rotation_enabled": true, "age_days": 900},
	"aws_acm_certificate": {"status": "ISSUED", "days_to_expiry": 120, "renewal_eligibility": "ELIGIBLE"},
	"aws_route53_zone": {"serve_signature": "SIGNING", "ksk_statuses": ["ACTIVE"]},
	"aws_cloudtrail": {
		"is_logging": true, "latest_delivery_error": "",
		"multi_region": true, "log_file_validation": true,
	},
}

signing_key := {"key_spec": "ECC_NIST_P256", "rotation_enabled": null, "age_days": 200}

res(t, patch) := {"resource": object.union_n([{"type": t, "name": "x"}, good[t], patch])}

# regal ignore:with-outside-test-context
ids(t, patch) := {v.id | some v in rs.violations with input as res(t, patch)}

test_every_healthy_resource_passes if {
	every t, _ in good {
		count(ids(t, {})) == 0
	}
}

test_plan_input_is_not_evaluated if {
	count(rs.violations) == 0 with input as {"resource_changes": [{
		"address": "aws_lambda_function.x", "type": "aws_lambda_function", "name": "x", "mode": "managed",
		"change": {"after": {}},
	}]}
}

test_lambda_not_active if "lambda_not_active" in ids("aws_lambda_function", {"state": "Pending"})

test_lambda_update_failed if "lambda_not_active" in ids("aws_lambda_function", {"last_update_status": "Failed"})

test_lambda_runtime_drift if "lambda_runtime_drift" in ids("aws_lambda_function", {"runtime": "nodejs18.x"})

test_lambda_missing_state_fails_closed if "lambda_not_active" in ids("aws_lambda_function", {"state": null})

test_log_retention_unset if "log_retention_unset" in ids("aws_cloudwatch_log_group", {"retention_in_days": null})

test_log_not_cmk if "log_group_not_cmk" in ids("aws_cloudwatch_log_group", {"kms_key_id": null})

test_alarm_actions_disabled if {
	"alarm_actions_disabled" in ids("aws_cloudwatch_metric_alarm", {"actions_enabled": false})
}

test_alarm_without_action if "alarm_actions_disabled" in ids("aws_cloudwatch_metric_alarm", {"alarm_action_count": 0})

test_event_rule_disabled if "event_rule_disabled" in ids("aws_cloudwatch_event_rule", {"state": "DISABLED"})

test_topic_not_encrypted if "topic_not_encrypted" in ids("aws_sns_topic", {"kms_master_key_id": ""})

test_topic_no_subscriber if "topic_no_subscriber" in ids("aws_sns_topic", {"subscriptions_confirmed": 0})

test_queue_not_encrypted if "queue_not_encrypted" in ids("aws_sqs_queue", {"encrypted": false})

test_dead_letter_not_empty if "dead_letter_not_empty" in ids("aws_sqs_queue", {"messages": 2})

test_ordinary_queue_with_messages_passes if {
	count(ids("aws_sqs_queue", {"messages": 2, "dead_letter_for": []})) == 0
}

test_table_not_active if "table_not_active" in ids("aws_dynamodb_table", {"table_status": "DELETING"})

test_table_pitr_disabled if "table_pitr_disabled" in ids("aws_dynamodb_table", {"pitr_status": "DISABLED"})

test_table_encryption_disabled if "table_not_encrypted" in ids("aws_dynamodb_table", {"sse_status": "DISABLED"})

test_table_kms_encryption_passes if count(ids("aws_dynamodb_table", {"sse_status": "ENABLED"})) == 0

test_api_stage_without_access_log if {
	"api_stage_no_access_log" in ids("aws_apigatewayv2_api", {"stages": [{"name": "$default", "access_log": false}]})
}

test_user_pool_mfa_optional if {
	"user_pool_mfa_not_required" in ids("aws_cognito_user_pool", {"mfa_configuration": "OPTIONAL"})
}

test_user_pool_deletion_unprotected if {
	"user_pool_deletion_unprotected" in ids("aws_cognito_user_pool", {"deletion_protection": "INACTIVE"})
}

test_unreadable_fact_is_not_a_finding if {
	count(ids("aws_cognito_user_pool", {"deletion_protection": "INACTIVE", "read_errors": ["deletion_protection"]})) == 0
}

test_kms_key_disabled if "kms_key_not_enabled" in ids("aws_kms_key", {"key_state": "PendingDeletion"})

test_kms_rotation_off if "kms_rotation_disabled" in ids("aws_kms_key", {"rotation_enabled": false})

test_signing_key_within_cryptoperiod_passes if count(ids("aws_kms_key", signing_key)) == 0

test_signing_key_overdue if {
	"kms_signing_key_overdue" in ids("aws_kms_key", object.union(signing_key, {"age_days": 366}))
}

test_signing_key_of_unknown_age_fails_closed if {
	"kms_signing_key_overdue" in ids("aws_kms_key", object.union(signing_key, {"age_days": null}))
}

test_old_symmetric_key_is_not_overdue if count(ids("aws_kms_key", {"age_days": 5000})) == 0

test_certificate_expired if "certificate_not_issued" in ids("aws_acm_certificate", {"status": "EXPIRED"})

test_certificate_expiring if "certificate_expiring" in ids("aws_acm_certificate", {"days_to_expiry": 29})

test_certificate_unknown_expiry_fails_closed if {
	"certificate_expiring" in ids("aws_acm_certificate", {"days_to_expiry": null})
}

test_certificate_not_renewable if {
	"certificate_not_renewable" in ids("aws_acm_certificate", {"renewal_eligibility": "INELIGIBLE"})
}

test_dnssec_not_signing if "dnssec_not_signing" in ids("aws_route53_zone", {"serve_signature": "NOT_SIGNING"})

test_dnssec_key_inactive if "dnssec_not_signing" in ids("aws_route53_zone", {"ksk_statuses": ["ACTIVE", "INACTIVE"]})

test_dnssec_without_keys if "dnssec_not_signing" in ids("aws_route53_zone", {"ksk_statuses": []})

test_trail_stopped if "trail_not_logging" in ids("aws_cloudtrail", {"is_logging": false})

test_trail_delivery_error if "trail_delivery_error" in ids("aws_cloudtrail", {"latest_delivery_error": "AccessDenied"})

test_trail_single_region if "trail_not_multi_region" in ids("aws_cloudtrail", {"multi_region": false})

test_trail_validation_off if "trail_validation_disabled" in ids("aws_cloudtrail", {"log_file_validation": false})
