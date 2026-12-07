# =============================================================================
# LIVE STATUS OF KEYS, CERTIFICATES, DNSSEC AND THE AUDIT TRAIL (VDR-TFR-MVX)
# =============================================================================
# The rest of package policy.terraform.runtime_status (runtime_status.rego
# holds the shared helpers and the compute and operations rules). Facts come
# from infrastructure/lambda/status.js; read_errors works as described there.
# =============================================================================

package policy.terraform.runtime_status

import data.policy.gate

# Longest an asymmetric signing key may stay in use. KMS cannot rotate these
# keys itself, so a new key must replace the old one (NIST SP 800-57 Part 1
# suggests one to three years for a signing key). Operator decision, 2026-12-07.
signing_key_cryptoperiod_days := 365

# Shortest remaining validity a certificate may have. ACM renews eligible
# certificates 60 days before expiry, so 30 days left means renewal failed.
certificate_min_days := 30

# A missing or non-numeric fact never satisfies a bound (Rego orders null
# below every number, so a bare comparison would pass it).
number_at_most(v, limit) if {
	is_number(v)
	v <= limit
}

number_at_least(v, limit) if {
	is_number(v)
	v >= limit
}

dnssec_signing(r) if {
	r.serve_signature == "SIGNING"
	count(r.ksk_statuses) > 0
	every s in r.ksk_statuses {
		s == "ACTIVE"
	}
}

# METADATA
# title: A KMS key is enabled
# description: A disabled key, or one pending deletion, can no longer encrypt, decrypt or sign.
# custom:
#   id: kms_key_not_enabled
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-12]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_kms_key]
#   runtime_only: true
violations contains violation if {
	r := live("aws_kms_key")
	gate.attribute_read_ok(r, "state")
	object.get(r, "key_state", null) != "Enabled"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("KMS key %s is %s; expected Enabled", [gate.address_of(r), object.get(r, "key_state", null)]),
	)
}

# METADATA
# title: A symmetric KMS key rotates automatically
# description: KMS rotates a symmetric key's material yearly only when rotation is on.
# custom:
#   id: kms_rotation_disabled
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [sc-12]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_kms_key]
#   runtime_only: true
violations contains violation if {
	r := live("aws_kms_key")
	gate.attribute_read_ok(r, "state")
	gate.attribute_read_ok(r, "rotation")
	r.key_spec == "SYMMETRIC_DEFAULT"
	object.get(r, "rotation_enabled", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("KMS key %s does not rotate automatically", [gate.address_of(r)]),
	)
}

# METADATA
# title: An asymmetric KMS key is replaced within its cryptoperiod
# description: >-
#   KMS cannot rotate an asymmetric key, so a key older than the cryptoperiod has outlived its approved
#   use. A key of unknown age fails.
# custom:
#   id: kms_signing_key_overdue
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [sc-12]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_kms_key]
#   runtime_only: true
violations contains violation if {
	r := live("aws_kms_key")
	gate.attribute_read_ok(r, "state")
	object.get(r, "key_spec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
	not number_at_most(object.get(r, "age_days", null), signing_key_cryptoperiod_days)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"KMS key %s is %s days old; its cryptoperiod is %d days",
			[gate.address_of(r), json.marshal(object.get(r, "age_days", null)), signing_key_cryptoperiod_days],
		),
	)
}

# METADATA
# title: A TLS certificate is issued
# description: A certificate that is not ISSUED (expired, revoked, failed or pending) cannot serve TLS.
# custom:
#   id: certificate_not_issued
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-17]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_acm_certificate]
#   runtime_only: true
violations contains violation if {
	r := live("aws_acm_certificate")
	gate.attribute_read_ok(r, "certificate")
	object.get(r, "status", null) != "ISSUED"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Certificate %s is %s; expected ISSUED", [gate.address_of(r), object.get(r, "status", null)]),
	)
}

# METADATA
# title: A TLS certificate is not close to expiry
# description: >-
#   ACM renews an eligible certificate well before it expires; one this close to expiry has not renewed.
#   A certificate of unknown expiry fails.
# custom:
#   id: certificate_expiring
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-17]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_acm_certificate]
#   runtime_only: true
violations contains violation if {
	r := live("aws_acm_certificate")
	gate.attribute_read_ok(r, "certificate")
	not number_at_least(object.get(r, "days_to_expiry", null), certificate_min_days)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Certificate %s expires in %s days; the minimum is %d",
			[gate.address_of(r), json.marshal(object.get(r, "days_to_expiry", null)), certificate_min_days],
		),
	)
}

# METADATA
# title: A TLS certificate renews automatically
# description: ACM renews a certificate only while it is eligible for managed renewal.
# custom:
#   id: certificate_not_renewable
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [sc-17]
#   ksi_ids: [KSI-SVC-ASM]
#   resource_types: [aws_acm_certificate]
#   runtime_only: true
violations contains violation if {
	r := live("aws_acm_certificate")
	gate.attribute_read_ok(r, "certificate")
	object.get(r, "renewal_eligibility", null) != "ELIGIBLE"
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Certificate %s renewal eligibility is %s; expected ELIGIBLE",
			[gate.address_of(r), object.get(r, "renewal_eligibility", null)],
		),
	)
}

# METADATA
# title: The hosted zone signs its records with DNSSEC
# description: >-
#   The zone must serve signatures, and it must have at least one key-signing key, every one of them
#   ACTIVE.
# custom:
#   id: dnssec_not_signing
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [sc-20, sc-21]
#   ksi_ids: [KSI-SVC-SIN]
#   resource_types: [aws_route53_zone]
#   runtime_only: true
violations contains violation if {
	r := live("aws_route53_zone")
	gate.attribute_read_ok(r, "dnssec")
	not dnssec_signing(r)
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf(
			"Hosted zone %s serves signatures %s with key-signing keys [%s]; expected SIGNING with every key ACTIVE",
			[
				gate.address_of(r),
				object.get(r, "serve_signature", null),
				concat(", ", [sprintf("%s", [k]) | some k in object.get(r, "ksk_statuses", [])]),
			],
		),
	)
}

# METADATA
# title: The audit trail is logging and delivering
# description: A trail that is stopped, or that cannot deliver to its bucket, records nothing.
# custom:
#   id: trail_not_logging
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudtrail]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudtrail")
	gate.attribute_read_ok(r, "status")
	object.get(r, "is_logging", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Trail %s is not logging", [gate.address_of(r)]),
	)
}

# METADATA
# title: The audit trail reports no delivery error
# description: The latest delivery to the log bucket failed.
# custom:
#   id: trail_delivery_error
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudtrail]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudtrail")
	gate.attribute_read_ok(r, "status")
	has_key(r, "latest_delivery_error")
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		# The error text is not repeated: the published signal carries no AWS error message.
		sprintf("Trail %s reports a delivery error", [gate.address_of(r)]),
	)
}

# METADATA
# title: The audit trail covers every region
# description: A single-region trail misses activity in the other regions.
# custom:
#   id: trail_not_multi_region
#   category: infrastructure
#   severity: MEDIUM
#   nist_controls: [cm-6]
#   ksi_ids: [KSI-MLA-EVC]
#   resource_types: [aws_cloudtrail]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudtrail")
	gate.attribute_read_ok(r, "config")
	object.get(r, "multi_region", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Trail %s is not multi-region", [gate.address_of(r)]),
	)
}

# METADATA
# title: The audit trail validates its log files
# description: Without digest files, a changed or deleted log file cannot be detected.
# custom:
#   id: trail_validation_disabled
#   category: infrastructure
#   severity: HIGH
#   nist_controls: [au-9]
#   ksi_ids: [KSI-MLA-OSM]
#   resource_types: [aws_cloudtrail]
#   runtime_only: true
violations contains violation if {
	r := live("aws_cloudtrail")
	gate.attribute_read_ok(r, "config")
	object.get(r, "log_file_validation", null) != true
	violation := gate.make_violation(
		rego.metadata.rule().custom,
		r.name,
		gate.address_of(r),
		sprintf("Trail %s does not validate its log files", [gate.address_of(r)]),
	)
}
