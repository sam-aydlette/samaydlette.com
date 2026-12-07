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
}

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
