package kms_test

import data.policy.terraform.kms

_key(name, usage, statements) := {"resource_changes": [{
	"address": sprintf("aws_kms_key.%s", [name]), "mode": "managed", "type": "aws_kms_key", "name": name,
	"change": {"actions": ["update"], "before": {}, "after": {
		"key_usage": usage,
		"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
	}},
}]}

_root := {
	"Sid": "EnableIAMUserPermissions", "Effect": "Allow",
	"Principal": {"AWS": "arn:aws:iam::ACCOUNT:root"}, "Action": "kms:*", "Resource": "*",
}

_pin(signer) := {
	"Sid": "OnlyTheRuntimeSigns", "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "kms:Sign", "Resource": "*",
	"Condition": {"ArnNotEquals": {"aws:PrincipalArn": signer}},
}

_dnssec := {
	"Effect": "Allow", "Principal": {"Service": "dnssec-route53.amazonaws.com"},
	"Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"], "Resource": "*",
}

ids(v) := {x.id | some x in v}

test_a_signing_key_left_to_iam_fails if {
	ids(kms.violations) == {"signing_key_signer_not_pinned"} with input as _key("runtime_signing", "SIGN_VERIFY", [_root])
}

test_a_signing_key_that_names_its_signer_passes if {
	plan := _key("runtime_signing", "SIGN_VERIFY", [_root, _pin("arn:aws:iam::ACCOUNT:role/runtime")])
	count(kms.violations) == 0 with input as plan
}

test_a_deny_that_allows_several_signers_fails if {
	two := _pin(["arn:aws:iam::ACCOUNT:role/a", "arn:aws:iam::ACCOUNT:role/b"])
	plan := _key("runtime_signing", "SIGN_VERIFY", [_root, two])
	ids(kms.violations) == {"signing_key_signer_not_pinned"} with input as plan
}

test_a_deny_on_another_action_does_not_count if {
	other := object.union(_pin("arn:aws:iam::ACCOUNT:role/runtime"), {"Action": "kms:Decrypt"})
	plan := _key("runtime_signing", "SIGN_VERIFY", [_root, other])
	ids(kms.violations) == {"signing_key_signer_not_pinned"} with input as plan
}

test_a_service_signed_key_is_out_of_scope if {
	count(kms.violations) == 0 with input as _key("dnssec_ksk", "SIGN_VERIFY", [_root, _dnssec])
}

test_an_encryption_key_is_out_of_scope if {
	count(kms.violations) == 0 with input as _key("at_rest", "ENCRYPT_DECRYPT", [_root])
}

test_a_live_resource_is_not_judged if {
	resource := {"type": "aws_kms_key", "name": "runtime_signing", "values": {"key_usage": "SIGN_VERIFY"}}
	count(kms.violations) == 0 with input as {"resource": resource}
}
