# =============================================================================
# LIVE STATUS OF INVENTORIED RESOURCES (VDR-TFR-MVX)
# =============================================================================
# The runtime Lambda reads the live status of every function, log group,
# alarm, schedule, topic, queue, table, API, user pool, KMS key, certificate,
# hosted zone and trail the inventory lists
# (infrastructure/lambda/status.js) and evaluates each as {resource: ...}.
# These rules decide pass or fail on those facts; the key, certificate,
# DNSSEC and trail rules are in runtime_status_security.rego.
#
# Runtime only: a Terraform plan carries intended configuration, not status,
# so every rule here requires a live resource input (gate.is_resource_input).
# A fact the reader could not observe is listed in read_errors and raises
# resource_read_error instead of a finding (gate.rego).
# =============================================================================

package policy.terraform.runtime_status

import data.policy.gate

live(t) := r if {
	gate.is_resource_input
	some r in gate.resources
	r.type == t
}

has_key(r, k) if {
	v := object.get(r, k, null)
	is_string(v)
	v != ""
}

lambda_healthy(r) if {
	r.state == "Active"
	r.last_update_status == "Successful"
}

retention_set(r) if object.get(r, "retention_in_days", 0) > 0

alarm_notifies(r) if {
	r.actions_enabled == true
	r.alarm_action_count > 0
}

# METADATA
# title: A Lambda function is active and its last update succeeded
# description: >-
#   A function that is not Active, or whose last update did not succeed, is not running the code the
#   inventory describes.
# custom:
#   id: lambda_not_active
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_lambda_function]
#   runtime_only: true
violations contains violation if {
	r := live("aws_lambda_function")
	gate.attribute_read_ok(r, "state")
	not lambda_healthy(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Lambda function %s is %s (last update: %s); expected Active and Successful",
			[
				gate.address_of(r),
				object.get(r, "state", null),
				object.get(r, "last_update_status", null),
			],
		),
	)
}

# METADATA
# title: A Lambda function runs the runtime the inventory records
# description: The live runtime differs from the runtime recorded at deploy.
# custom:
#   id: lambda_runtime_drift
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cm-2, cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_lambda_function]
#   runtime_only: true
violations contains violation if {
	r := live("aws_lambda_function")
	gate.attribute_read_ok(r, "runtime")
	object.get(r, "runtime", null) != object.get(r, "expected_runtime", null)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Lambda function %s runs %s; the inventory records %s",
			[
				gate.address_of(r),
				object.get(r, "runtime", null),
				object.get(r, "expected_runtime", null),
			],
		),
	)
}

# METADATA
# title: A log group has a retention period
# description: A log group with no retention setting keeps logs forever, outside the retention the system defines.
# custom:
#   id: log_retention_unset
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudwatch_log_group]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudwatch_log_group")
	gate.attribute_read_ok(r, "retention")
	not retention_set(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Log group %s has no retention period", [gate.address_of(r)]),
	)
}

# METADATA
# title: A log group is encrypted with a customer-managed KMS key
# description: Log data at rest must be encrypted with a key the system controls.
# custom:
#   id: log_group_not_cmk
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-28]
#   ksi_ids: [KSI-SVC-SIN]
#   resource_types: [aws_cloudwatch_log_group]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudwatch_log_group")
	gate.attribute_read_ok(r, "encryption")
	not has_key(r, "kms_key_id")
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Log group %s is not encrypted with a KMS key", [gate.address_of(r)]),
	)
}

# METADATA
# title: An alarm's actions are enabled and it notifies someone
# description: An alarm whose actions are disabled, or that has no action, raises nothing.
# custom:
#   id: alarm_actions_disabled
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [ca-7]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudwatch_metric_alarm]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudwatch_metric_alarm")
	gate.attribute_read_ok(r, "actions")
	not alarm_notifies(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Alarm %s has actions disabled or no alarm action", [gate.address_of(r)]),
	)
}

# METADATA
# title: A scheduled rule is enabled
# description: A disabled schedule stops the assessment or watchdog it triggers.
# custom:
#   id: event_rule_disabled
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [ca-7]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudwatch_event_rule]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudwatch_event_rule")
	gate.attribute_read_ok(r, "state")
	object.get(r, "state", null) != "ENABLED"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("EventBridge rule %s is %s; expected ENABLED", [gate.address_of(r), object.get(r, "state", null)]),
	)
}

# METADATA
# title: An SNS topic is encrypted with a KMS key
# description: Alert messages at rest must be encrypted.
# custom:
#   id: topic_not_encrypted
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-28]
#   ksi_ids: [KSI-SVC-SIN]
#   resource_types: [aws_sns_topic]
#   runtime_only: true
violations contains violation if {
	r := live("aws_sns_topic")
	gate.attribute_read_ok(r, "encryption")
	not has_key(r, "kms_master_key_id")
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("SNS topic %s is not encrypted with a KMS key", [gate.address_of(r)]),
	)
}

# METADATA
# title: An SNS topic has a confirmed subscription
# description: An alert topic nobody is subscribed to delivers its alerts to no one.
# custom:
#   id: topic_no_subscriber
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [ca-7]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_sns_topic]
#   runtime_only: true
violations contains violation if {
	r := live("aws_sns_topic")
	gate.attribute_read_ok(r, "subscriptions")
	object.get(r, "subscriptions_confirmed", null) < 1
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("SNS topic %s has no confirmed subscription", [gate.address_of(r)]),
	)
}

# METADATA
# title: An SQS queue is encrypted
# description: Queued messages at rest must be encrypted.
# custom:
#   id: queue_not_encrypted
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-28]
#   ksi_ids: [KSI-SVC-SIN]
#   resource_types: [aws_sqs_queue]
#   runtime_only: true
violations contains violation if {
	r := live("aws_sqs_queue")
	gate.attribute_read_ok(r, "encryption")
	object.get(r, "encrypted", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("SQS queue %s is not encrypted", [gate.address_of(r)]),
	)
}

# METADATA
# title: A Lambda dead-letter queue is empty
# description: A message in a function's dead-letter queue is an invocation that failed and was never handled.
# custom:
#   id: dead_letter_not_empty
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [ca-7]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_sqs_queue]
#   runtime_only: true
violations contains violation if {
	r := live("aws_sqs_queue")
	gate.attribute_read_ok(r, "messages")
	count(object.get(r, "dead_letter_for", [])) > 0
	object.get(r, "messages", 0) > 0
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Dead-letter queue %s holds %d failed invocation(s) of %s",
			[
				gate.address_of(r),
				object.get(r, "messages", 0),
				concat(", ", object.get(r, "dead_letter_for", [])),
			],
		),
	)
}

# METADATA
# title: A DynamoDB table is active
# description: A table that is not ACTIVE cannot serve its purpose.
# custom:
#   id: table_not_active
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_dynamodb_table]
#   runtime_only: true
violations contains violation if {
	r := live("aws_dynamodb_table")
	gate.attribute_read_ok(r, "status")
	object.get(r, "table_status", null) != "ACTIVE"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("DynamoDB table %s is %s; expected ACTIVE", [gate.address_of(r), object.get(r, "table_status", null)]),
	)
}

# METADATA
# title: A DynamoDB table has point-in-time recovery
# description: Without point-in-time recovery the table cannot be restored to a recent state.
# custom:
#   id: table_pitr_disabled
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cp-9]
#   ksi_ids: [KSI-RPL-ABO]
#   resource_types: [aws_dynamodb_table]
#   runtime_only: true
violations contains violation if {
	r := live("aws_dynamodb_table")
	gate.attribute_read_ok(r, "backups")
	object.get(r, "pitr_status", null) != "ENABLED"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"DynamoDB table %s has point-in-time recovery %s",
			[
				gate.address_of(r),
				object.get(r, "pitr_status", null),
			],
		),
	)
}

# METADATA
# title: A DynamoDB table is encrypted at rest
# description: >-
#   DynamoDB encrypts every table; no encryption setting means an AWS-owned key. Only a disabled setting
#   fails.
# custom:
#   id: table_not_encrypted
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-28]
#   ksi_ids: [KSI-SVC-SIN]
#   resource_types: [aws_dynamodb_table]
#   runtime_only: true
violations contains violation if {
	r := live("aws_dynamodb_table")
	gate.attribute_read_ok(r, "status")
	object.get(r, "sse_status", null) in {"DISABLED", "DISABLING"}
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("DynamoDB table %s encryption is %s", [gate.address_of(r), object.get(r, "sse_status", null)]),
	)
}

# METADATA
# title: Every API stage writes access logs
# description: A stage without access logging serves requests nobody can audit.
# custom:
#   id: api_stage_no_access_log
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [au-2, au-12]
#   ksi_ids: [KSI-MLA-LET]
#   resource_types: [aws_apigatewayv2_api]
#   runtime_only: true
violations contains violation if {
	r := live("aws_apigatewayv2_api")
	gate.attribute_read_ok(r, "stages")
	some stage in object.get(r, "stages", [])
	stage.access_log != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("API %s stage %s has no access logging", [gate.address_of(r), stage.name]),
	)
}

# METADATA
# title: A user pool requires MFA
# description: Every user must sign in with a second factor.
# custom:
#   id: user_pool_mfa_not_required
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [ia-2.1, ia-2.2]
#   ksi_ids: [KSI-IAM-APM]
#   resource_types: [aws_cognito_user_pool]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cognito_user_pool")
	gate.attribute_read_ok(r, "mfa")
	object.get(r, "mfa_configuration", null) != "ON"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("User pool %s has MFA %s; expected ON", [gate.address_of(r), object.get(r, "mfa_configuration", null)]),
	)
}

# METADATA
# title: A user pool has deletion protection
# description: An unprotected user pool, and every account in it, can be deleted in one call.
# custom:
#   id: user_pool_deletion_unprotected
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cp-10]
#   ksi_ids: [KSI-RPL-ABO]
#   resource_types: [aws_cognito_user_pool]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cognito_user_pool")
	gate.attribute_read_ok(r, "deletion_protection")
	object.get(r, "deletion_protection", null) != "ACTIVE"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"User pool %s has deletion protection %s; expected ACTIVE",
			[
				gate.address_of(r),
				object.get(r, "deletion_protection", null),
			],
		),
	)
}
