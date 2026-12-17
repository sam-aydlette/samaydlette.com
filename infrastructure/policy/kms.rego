# =============================================================================
# KMS SIGNING KEY POLICY
# =============================================================================
# A signature is only evidence of who signed if the key says who may sign. A key
# policy that hands kms:Sign to IAM ("root" with kms:*) lets any principal that
# can change IAM grant itself signing, and nothing would notice. So every
# SIGN_VERIFY key that this system signs with must deny kms:Sign to every
# principal but one, by aws:PrincipalArn.
#
# A key an AWS service signs with (the Route 53 DNSSEC key-signing key) is out of
# scope: its policy grants a service principal, and a principal-ARN deny does not
# describe that signer.
#
# Plan input only: the runtime Lambda cannot read key policies (it holds no
# kms:GetKeyPolicy), so a live resource carries no policy to judge.
# =============================================================================

package policy.terraform.kms

import data.policy.gate

_list(x) := x if is_array(x)

_list(x) := [x] if not is_array(x)

default _statements(_) := []

_statements(r) := _list(json.unmarshal(r.values.policy).Statement) if is_string(r.values.policy)

_statements(r) := _list(r.values.policy.Statement) if is_object(r.values.policy)

_signs(s) if "kms:Sign" in _list(s.Action)

_signs(s) if "kms:*" in _list(s.Action)

_service_signed(r) if {
	some s in _statements(r)
	s.Effect == "Allow"
	s.Principal.Service
	_signs(s)
}

_any_principal("*")

_any_principal(p) if p.AWS == "*"

# One Deny of kms:Sign for every principal whose ARN is not the one signer.
_names_one_signer(r) if {
	some s in _statements(r)
	s.Effect == "Deny"
	"kms:Sign" in _list(s.Action)
	_any_principal(s.Principal)
	signer := s.Condition.ArnNotEquals["aws:PrincipalArn"]
	count(_list(signer)) == 1
}

# METADATA
# title: A signing key names its one signer
# description: >-
#   A SIGN_VERIFY key this system signs with must deny kms:Sign to every
#   principal but one, so a signature cannot come from whoever IAM later allows.
# custom:
#   id: signing_key_signer_not_pinned
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-12, ac-6]
#   ksi_ids: [KSI-SVC-ASM, KSI-IAM-ELP]
#   resource_types: [aws_kms_key]
violations contains violation if {
	gate.is_plan_input
	some r in gate.resources
	r.type == "aws_kms_key"
	r.values.key_usage == "SIGN_VERIFY"
	not _service_signed(r)
	not _names_one_signer(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		"A signing key's policy must deny kms:Sign to every principal but its one signer (aws:PrincipalArn)",
	)
}
