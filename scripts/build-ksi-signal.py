#!/usr/bin/env python3
# =============================================================================
# DEPLOY-TIME KSI SIGNAL EMITTER
# =============================================================================
# Produces ksi-signal.json — a FedRAMP 20x-style KSI validation signal extended
# with normalized component identifiers, as proposed in
# https://samaydlette.com/pages/article-27.html.
#
# Inputs (joined into one signal):
#   - terraform output -json            → ARNs of deployed AWS resources
#   - terraform show -json              → full state, used for resource discovery
#   - lambda/package-lock.json          → npm packages inside the compliance Lambda
#   - sbom-*.json      (CycloneDX)      → each app's dependency trees, as named in
#                                         data/apps.json (Syft, via scripts/scan-sca.sh)
#   - ../website/**/*.html              → static HTML artifacts (sha256-hashed)
#   - validations.json                  → OPA results from scripts/terraform-plan.sh
#   - GITHUB_* env vars                 → SLSA-style build provenance (when in CI)
#
# Output:
#   - ksi-signal.json — conforms to schemas/ksi-signal.schema.json
#
# Run from the infrastructure/ directory:
#   python3 ../scripts/build-ksi-signal.py
# =============================================================================

import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Shared generator helpers. The insert is __file__-relative, so this script stays
# runnable standalone from any working directory (see scripts/_common.py).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import fedramp_id, sha256_file  # noqa: E402
import _apps  # noqa: E402
import _ksi_methods  # noqa: E402
import _redact  # noqa: E402

# =============================================================================
# CONSTANTS
# =============================================================================
# These are the cross-CSP normalization decisions called out explicitly in the
# accompanying research paper. Adding a new CSP means extending TYPE_BY_TF_TYPE
# (and possibly the schema's component.type enum) — the join keys themselves
# (PURL for software, native ARN/ID for cloud, sha256 for static content)
# don't need to change.
# =============================================================================

SIGNAL_VERSION = "1.0.0"
SYSTEM_ID = "urn:samaydlette:website-prod"
CSP = "aws"

# Maps Terraform resource types to the normalized component.type vocabulary in
# the schema. Resource types that aren't a "component" in the portfolio sense
# (IAM bindings, bucket-attached config like versioning/encryption, log groups)
# are absent on purpose — their effect is folded into attributes on the parent
# component, not represented as separate components.
TYPE_BY_TF_TYPE = {
    "aws_s3_bucket": "object_store",
    "aws_cloudfront_distribution": "cdn_distribution",
    "aws_lambda_function": "function",
    "aws_route53_zone": "dns_zone",
    "aws_acm_certificate": "tls_certificate",
    "aws_cloudwatch_event_rule": "event_schedule",
    "aws_iam_role": "iam_role",
    "aws_iam_role_policy": "iam_policy",
    "aws_iam_policy": "iam_policy",  # managed policy (e.g., bootstrap assessment-readonly)
    # CI/CD identity plane (infrastructure/bootstrap): the GitHub OIDC provider,
    # the deploy/assessment roles (aws_iam_role above), and the operators group.
    # These are the highest-privilege identities governing the production system,
    # so they are inventoried, not excused — ingested from the bootstrap module's
    # separate Terraform state by build_bootstrap_components().
    "aws_iam_group": "iam_group",
    # Every IAM user (infrastructure/bootstrap/iam-users.tf): the operator and the
    # machine users. Before 2026-11-20 they were outside Terraform and invisible here.
    "aws_iam_user": "iam_user",
    "aws_iam_openid_connect_provider": "oidc_provider",
    "aws_cloudtrail": "audit_log_trail",
    "aws_cloudwatch_log_group": "log_group",
    # In-boundary components previously omitted (assessment F-1/B-1): the API
    # Gateway fronting the Silk Reeling app, the two Secrets Manager secrets it
    # reads, and the customer-managed KMS key. The reconciliation gate's live
    # deny-by-default enumeration (scripts/reconcile.py, invariant a) fails the
    # build if any live in-boundary resource is still missing from the inventory.
    "aws_apigatewayv2_api": "api_gateway",
    "aws_secretsmanager_secret": "secrets_manager",
    "aws_kms_key": "kms_key",
    # Task 3: the Cognito user pool is the identity provider gating the Silk
    # Reeling app (replaced the shared Basic-Auth secret). Its app client and
    # Hosted-UI domain fold into it as attributes (ATTRIBUTE_PARENTS below).
    "aws_cognito_user_pool": "identity_provider",
    # The evidence-alerting path (infrastructure/watchdog.tf) and the compliance
    # Lambda's dead-letter queue. These were silently skipped, so the SSP, IIW
    # and VDR did not show the topic that pages the operator, the alarms that
    # drive it, or the queue that holds failed runs.
    "aws_sns_topic": "notification_topic",
    "aws_cloudwatch_metric_alarm": "metric_alarm",
    "aws_sqs_queue": "message_queue",
    # The Terraform state lock (bootstrap stack). Found missing from the inventory
    # by the independent corroboration (RAMPART on TAP), 2026-10-01.
    "aws_dynamodb_table": "kv_table",
    # IAM Access Analyzer's external-access analyzer (infrastructure/security-services.tf).
    # Inspector's Lambda scanning is an account setting with no resource, so it is
    # a leveraged service in the boundary classification, not a component.
    "aws_accessanalyzer_analyzer": "access_analyzer",
    # Security Hub CSPM's hub and GuardDuty's detector (infrastructure/security-services.tf).
    # AWS Config's recorder and delivery channel are account settings with no ARN,
    # so AWS Config is a leveraged service, not a component.
    "aws_securityhub_account": "security_hub",
    "aws_guardduty_detector": "threat_detector",
}

# Authoritative, external type vocabulary: each normalized component.type maps
# to its CloudFormation resource-type identifier. This is what the schema now
# validates against (an open, vendor-maintained namespace) so a newly-added
# resource type cannot silently fall outside a hand-maintained enum — it carries
# its CFN type on the `resource_type` field, and an unmapped one is caught by
# the gate rather than disappearing. Software/external components (npm, pypi,
# html, external_service) are not AWS resources and carry no CFN type.
CFN_TYPE_BY_NORMALIZED = {
    "object_store": "AWS::S3::Bucket",
    "cdn_distribution": "AWS::CloudFront::Distribution",
    "function": "AWS::Lambda::Function",
    "dns_zone": "AWS::Route53::HostedZone",
    "tls_certificate": "AWS::CertificateManager::Certificate",
    "event_schedule": "AWS::Events::Rule",
    "iam_role": "AWS::IAM::Role",
    "iam_policy": "AWS::IAM::RolePolicy",
    "iam_group": "AWS::IAM::Group",
    "iam_user": "AWS::IAM::User",
    "oidc_provider": "AWS::IAM::OIDCProvider",
    "audit_log_trail": "AWS::CloudTrail::Trail",
    "log_group": "AWS::Logs::LogGroup",
    "api_gateway": "AWS::ApiGatewayV2::Api",
    "secrets_manager": "AWS::SecretsManager::Secret",
    "kms_key": "AWS::KMS::Key",
    "identity_provider": "AWS::Cognito::UserPool",
    "notification_topic": "AWS::SNS::Topic",
    "metric_alarm": "AWS::CloudWatch::Alarm",
    "message_queue": "AWS::SQS::Queue",
    "kv_table": "AWS::DynamoDB::Table",
    "access_analyzer": "AWS::AccessAnalyzer::Analyzer",
    "security_hub": "AWS::SecurityHub::Hub",
    "threat_detector": "AWS::GuardDuty::Detector",
    "account": "AWS::::Account",  # Security Hub's resource type for the account
}

# Resource types that fold into a parent component as attributes. The mapping
# value is the parent component's normalized type — used to find the parent.
ATTRIBUTE_PARENTS = {
    "aws_s3_bucket_versioning": "object_store",
    "aws_s3_bucket_server_side_encryption_configuration": "object_store",
    "aws_s3_bucket_public_access_block": "object_store",
    "aws_s3_bucket_policy": "object_store",
    "aws_cloudfront_response_headers_policy": "cdn_distribution",
    # CloudFront standard logging v2 (bootstrap/cloudfront.tf): where the
    # distribution's access logs go.
    "aws_cloudwatch_log_delivery_source": "cdn_distribution",
    "aws_cloudwatch_log_delivery_destination": "cdn_distribution",
    "aws_cloudwatch_log_delivery": "cdn_distribution",
    # API Gateway sub-resources fold into the api_gateway component so a consumer
    # sees one interface with its route/integration/stage config, not four things.
    "aws_apigatewayv2_integration": "api_gateway",
    "aws_apigatewayv2_route": "api_gateway",
    "aws_apigatewayv2_stage": "api_gateway",
    # The Cognito JWT authorizer is a property of the API's access control, not a
    # standalone component — fold it into the api_gateway it protects (Task 3).
    "aws_apigatewayv2_authorizer": "api_gateway",
    # The app client and Hosted-UI domain are facets of the identity provider.
    "aws_cognito_user_pool_client": "identity_provider",
    "aws_cognito_user_pool_domain": "identity_provider",
    # The topic's access policy is a facet of the topic.
    "aws_sns_topic_policy": "notification_topic",
}

# Resource types that are neither a component nor folded into one, each with
# the reason. Every managed resource in a state must be in TYPE_BY_TF_TYPE,
# ATTRIBUTE_PARENTS or here; build_cloud_components refuses any other type, so
# a new resource type can't drop out of the inventory unnoticed.
NOT_COMPONENTS = {
    "aws_iam_role_policy_attachment": "binds a managed policy to a role; both are components",
    "aws_iam_group_policy": "an inline policy on the operators group, a component; not inventoried itself, unlike a role's inline policy",
    "aws_iam_group_policy_attachment": "binds a managed policy to the operators group, a component",
    "aws_iam_user_group_membership": "a user's group membership; the user and the group are components",
    "aws_iam_account_password_policy": "an account-wide setting with no resource ARN",
    "aws_s3_account_public_access_block": "an account-wide setting with no resource ARN",
    "aws_ebs_encryption_by_default": "an account-wide (per-region) setting with no resource ARN",
    "aws_iam_service_linked_role": "an AWS-managed role whose permissions AWS defines and only its service (AWS Config, a leveraged service) can assume",
    "aws_lambda_permission": "a statement in a function's resource policy, a component",
    "aws_cloudwatch_event_target": "binds a schedule to the function it invokes; both are components",
    "aws_cloudwatch_log_resource_policy": "an account-level policy letting a service write to log groups",
    "aws_s3_bucket_lifecycle_configuration": "a bucket setting",
    "aws_s3_bucket_logging": "a bucket setting",
    "aws_s3_bucket_ownership_controls": "a bucket setting",
    "aws_kms_alias": "a name for the KMS key, a component",
    "aws_route53_record": "a DNS record in the zone, a component",
    "aws_route53_hosted_zone_dnssec": "the zone's DNSSEC setting",
    "aws_route53_key_signing_key": "the zone's DNSSEC signing key, held in the KMS key (a component); not inventoried itself",
    "aws_route53_query_log": "the zone's query-logging setting",
    "aws_cloudfront_function": "code attached to the distribution, a component; not inventoried itself",
    "aws_cloudfront_origin_access_control": "the distribution's signed access to its bucket",
    "aws_inspector2_enabler": "an account setting; Inspector is a leveraged service in the boundary",
    "aws_config_configuration_recorder": "an account setting with no ARN; AWS Config is a leveraged service in the boundary",
    "aws_config_configuration_recorder_status": "turns the Config recorder on; an account setting",
    "aws_config_delivery_channel": "where the Config recorder delivers; an account setting",
    "aws_securityhub_standards_subscription": "a standard subscribed on the Security Hub hub, a component",
    "terraform_data": "Terraform-internal, with no cloud resource",
}

# =============================================================================
# MAS (Minimum Assessment Scope) attributes per component type
# =============================================================================
# Per FedRAMP 20x rule MAS-CSO-FLO, every information resource must declare a
# FIPS 199 security category and an information-flow summary. The defaults
# below are the system-specific assignments for samaydlette.com; another system
# would override these with its own categorization.
#
# Categorization rationale: this is a public static site with no PII, so
# confidentiality is LOW everywhere. Integrity is MODERATE because defacement
# is the highest-impact realistic threat. Availability is LOW because a
# personal site can tolerate downtime within the declared 21-day RTO.
# High-water mark across the system: MODERATE (driven by integrity).
# =============================================================================

MAS_DEFAULTS = {
    "object_store": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "cdn_distribution", "channel": "aws-internal-tls", "data_class": "public-content"},
            {"direction": "outbound", "counterparty": "cdn_distribution", "channel": "aws-internal-tls", "data_class": "public-content"},
            {"direction": "inbound", "counterparty": "github-actions", "channel": "tls-1.2", "data_class": "public-content"},
        ],
    },
    "cdn_distribution": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "public-internet", "channel": "tls-1.2", "data_class": "public-content"},
            {"direction": "outbound", "counterparty": "public-internet", "channel": "tls-1.2", "data_class": "public-content"},
            {"direction": "inbound", "counterparty": "object_store", "channel": "aws-internal-tls", "data_class": "public-content"},
        ],
    },
    "function": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "eventbridge", "channel": "aws-internal-tls", "data_class": "configuration"},
            {"direction": "outbound", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "configuration"},
            {"direction": "outbound", "counterparty": "object_store", "channel": "aws-internal-tls", "data_class": "audit"},
        ],
    },
    "npm_package": {
        "security_category": {"confidentiality": "not-applicable", "integrity": "moderate", "availability": "not-applicable"},
        "information_flow": [],
    },
    "pypi_package": {
        "security_category": {"confidentiality": "not-applicable", "integrity": "moderate", "availability": "not-applicable"},
        "information_flow": [],
    },
    # The CI/CD trust root (infrastructure/bootstrap). Categorized like the IAM
    # roles it governs: its compromise would grant deploy authority, so
    # confidentiality and integrity are MODERATE.
    "oidc_provider": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "github-actions", "channel": "tls-1.2", "data_class": "configuration"},
        ],
    },
    "iam_group": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [],
    },
    "iam_user": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [],
    },
    "html_artifact": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "outbound", "counterparty": "object_store", "channel": "aws-internal-tls", "data_class": "public-content"},
        ],
    },
    "dns_zone": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "public-internet", "channel": "dns", "data_class": "public-dns"},
            {"direction": "outbound", "counterparty": "public-internet", "channel": "dns", "data_class": "public-dns"},
        ],
    },
    "tls_certificate": {
        "security_category": {"confidentiality": "not-applicable", "integrity": "moderate", "availability": "low"},
        "information_flow": [],
    },
    "event_schedule": {
        "security_category": {"confidentiality": "not-applicable", "integrity": "low", "availability": "low"},
        "information_flow": [
            {"direction": "outbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "configuration"},
        ],
    },
    "iam_role": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "internal", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "authorization-claims"},
        ],
    },
    "iam_policy": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [],
    },
    "audit_log_trail": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "audit"},
        ],
    },
    # Its findings name which resources a principal outside the account can
    # reach: internal. Integrity moderate: a suppressed finding hides exposure.
    "access_analyzer": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "access-findings"},
        ],
    },
    # Their findings name weaknesses and threats in this account's resources:
    # internal. Integrity moderate: a suppressed finding hides a weakness.
    "security_hub": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "configuration-findings"},
        ],
    },
    "threat_detector": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "aws-service-api", "channel": "aws-internal-tls", "data_class": "threat-findings"},
        ],
    },
    # The account and its root user hold every permission in it: integrity and
    # confidentiality follow the most sensitive resource the account holds.
    "account": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "moderate"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "operator", "channel": "tls-1.2", "data_class": "account-administration"},
        ],
    },
    "log_group": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "logs"},
        ],
    },
    # Alarm notifications carry alarm metadata only (name, state, threshold,
    # reason). Integrity is moderate: a suppressed or forged page hides a
    # compliance breach.
    "notification_topic": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "metric_alarm", "channel": "aws-internal-tls", "data_class": "alarm-state"},
            {"direction": "outbound", "counterparty": "operator-email-out-of-boundary", "channel": "smtp", "data_class": "alarm-state"},
        ],
    },
    "metric_alarm": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "outbound", "counterparty": "notification_topic", "channel": "aws-internal-tls", "data_class": "alarm-state"},
        ],
    },
    # Failed async invocation records, which can carry the triggering event.
    "message_queue": {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "failed-invocation-events"},
        ],
    },
    # Holds Terraform lock IDs and state-file checksums only, never state contents.
    "kv_table": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "github-actions", "channel": "tls-1.2", "data_class": "configuration"},
            {"direction": "inbound", "counterparty": "operator", "channel": "tls-1.2", "data_class": "configuration"},
        ],
    },
    "external_service": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [],
    },
    "api_gateway": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "public-internet", "channel": "tls-1.2", "data_class": "user-input"},
            {"direction": "outbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "user-input"},
        ],
    },
    "secrets_manager": {
        # Confidentiality is MODERATE here: this resource holds credentials.
        # That does not raise the system high-water mark (still Moderate).
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "outbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "credential"},
        ],
    },
    "kms_key": {
        "security_category": {"confidentiality": "low", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "function", "channel": "aws-internal-tls", "data_class": "configuration"},
            {"direction": "inbound", "counterparty": "secrets_manager", "channel": "aws-internal-tls", "data_class": "configuration"},
        ],
    },
    "identity_provider": {
        # Confidentiality is MODERATE: the pool holds user credentials and TOTP
        # MFA secrets. Integrity is MODERATE (it is the access-control authority).
        # This does not raise the system high-water mark (still Moderate).
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "public-internet", "channel": "tls-1.2", "data_class": "credential"},
            {"direction": "outbound", "counterparty": "api_gateway", "channel": "tls-1.2", "data_class": "credential"},
        ],
    },
}

# =============================================================================
# IIW (Integrated Inventory Workbook) attributes per component type
# =============================================================================
# Stamped onto component.attributes so the canonical inventory carries the
# fields the FedRAMP IIW (SSP Appendix M) asked for: asset type, function,
# baseline configuration. The IIW CSV itself is retired (CR26 has no SSP); the
# fields stay because they describe each component.
# =============================================================================

IIW_DEFAULTS = {
    "object_store": {
        "function": "Origin storage for static site content and /.well-known/ artifacts",
        "diagram_label": "S3 origin bucket",
        "public": False,
        "baseline_configuration": "AWS S3 default + bucket policy enforcing OAC + public access block",
        "iiw_asset_type": "Object Storage (S3 bucket)",
    },
    "cdn_distribution": {
        "function": "Public content delivery (TLS 1.2+, OAC to origin)",
        "diagram_label": "CloudFront distribution",
        "public": True,
        "baseline_configuration": "AWS CloudFront default + custom security headers policy",
        "iiw_asset_type": "Content Delivery Network (CloudFront distribution)",
    },
    "function": {
        "function": "Daily runtime KSI emitter; revalidates live AWS configuration",
        "diagram_label": "Lambda — runtime KSI emitter",
        "public": False,
        "baseline_configuration": "AWS Lambda default + IAM scope (read 3 S3 config APIs, 1 CF distribution; write 1 S3 key)",
        "iiw_asset_type": "Compute Function (Lambda)",
    },
    "npm_package": {
        "function": "Runtime dependency of the compliance/KSI Lambda (npm)",
        "diagram_label": "Open-source policy and signing tooling running inside CI",
        "public": False,
        "baseline_configuration": "package-lock.json integrity hash; Dependabot-monitored",
        "iiw_asset_type": "Software Package (npm)",
    },
    "pypi_package": {
        "function": "Python dependency of an app in the factory (PyPI)",
        "diagram_label": "Open-source Python dependency of an app in the factory",
        "public": False,
        "baseline_configuration": "lockfile integrity hash; Dependabot-monitored",
        "iiw_asset_type": "Software Package (PyPI)",
    },
    "html_artifact": {
        "function": "Public site content",
        "diagram_label": "S3 origin bucket (content)",
        "public": True,
        "baseline_configuration": "Static HTML served via CloudFront; SHA-256 content-addressed in canonical inventory",
        "iiw_asset_type": "Static Content Artifact",
    },
    "dns_zone": {
        "function": "Authoritative DNS for the public domain",
        "diagram_label": "Route 53 hosted zone",
        "public": True,
        "baseline_configuration": "AWS Route 53; DNSSEC signing enabled (customer-managed KSK in KMS us-east-1, D-3; SC-20/SC-21)",
        "iiw_asset_type": "DNS Zone (Route 53)",
    },
    "tls_certificate": {
        "function": "Public TLS certificate for the CDN",
        "diagram_label": "ACM TLS certificate",
        "public": False,
        "baseline_configuration": "AWS ACM-managed; auto-renewing; FIPS-validated cipher suites via CloudFront",
        "iiw_asset_type": "TLS Certificate (ACM)",
    },
    "event_schedule": {
        "function": "Daily trigger for the runtime KSI emitter Lambda",
        "diagram_label": "EventBridge schedule",
        "public": False,
        "baseline_configuration": "AWS EventBridge default; rate-based schedule",
        "iiw_asset_type": "Event Schedule (EventBridge)",
    },
    "iam_role": {
        # Only for a role whose trust policy could not be read: no claim about
        # who it trusts. Readable roles get text from iam_role_text().
        "function": "IAM role",
        "diagram_label": "IAM role",
        "public": False,
        "baseline_configuration": "Trust policy hashed in attributes (trust_policy_sha256)",
        "iiw_asset_type": "IAM Role",
    },
    "iam_policy": {
        "function": "Inline IAM role policy",
        "diagram_label": "IAM — inline policy",
        "public": False,
        "baseline_configuration": "Inline role policy; body hashed in attributes (policy_document_sha256)",
        "iiw_asset_type": "IAM Policy",
    },
    "audit_log_trail": {
        "function": "Account-wide management-event audit (CloudTrail)",
        "diagram_label": "CloudTrail",
        "public": False,
        "baseline_configuration": "Account-managed; default management-event capture",
        "iiw_asset_type": "Audit Log Trail (CloudTrail)",
    },
    "access_analyzer": {
        "function": "Reports which resources a principal outside the account can reach (IAM Access Analyzer, external access)",
        "diagram_label": "IAM Access Analyzer",
        "public": False,
        "baseline_configuration": "Account-level external-access analyzer; findings read into the VDR as a detection feed",
        "iiw_asset_type": "Access Analyzer (IAM)",
    },
    "security_hub": {
        "function": "Evaluates the account's resources against NIST SP 800-53 Rev. 5 from AWS Config's records (AWS Security Hub CSPM)",
        "diagram_label": "Security Hub CSPM",
        "public": False,
        "baseline_configuration": "Account hub; AWS default standards off; NIST SP 800-53 Rev. 5 subscribed; us-east-2 only",
        "iiw_asset_type": "Security Hub (CSPM)",
    },
    "threat_detector": {
        "function": "Detects threats from CloudTrail, DNS and network activity (Amazon GuardDuty)",
        "diagram_label": "GuardDuty",
        "public": False,
        "baseline_configuration": "Account detector with AWS's default protection plans; us-east-2 only",
        "iiw_asset_type": "Threat Detector (GuardDuty)",
    },
    "account": {
        "function": "The AWS account that holds every resource in the boundary, and its root user",
        "diagram_label": "AWS account (root user)",
        "public": False,
        "baseline_configuration": "Single standalone account (not in an AWS Organization); root user with MFA",
        "iiw_asset_type": "Cloud account (AWS)",
    },
    "log_group": {
        "function": "CloudWatch log group for Lambda execution / Route 53 query logs",
        "diagram_label": "CloudWatch Logs",
        "public": False,
        "baseline_configuration": "AWS CloudWatch; 365-day retention (AU-11; POAM-017); customer-CMK encryption at rest (POAM-018)",
        "iiw_asset_type": "Log Group (CloudWatch)",
    },
    "notification_topic": {
        "function": "Evidence-alert topic: delivers CloudWatch alarm state changes to the operator by email",
        "diagram_label": "SNS evidence-alert topic",
        "public": False,
        "baseline_configuration": "AWS SNS; customer-CMK encryption at rest; publish limited to this account's evidence alarms (aws:SourceArn + aws:SourceAccount); email subscription created out of band",
        "iiw_asset_type": "Notification Topic (SNS)",
    },
    "metric_alarm": {
        "function": "Evidence SLA alarm on a watchdog metric (VDR age, runtime-signal age, nightly result)",
        "diagram_label": "CloudWatch alarm",
        "public": False,
        "baseline_configuration": "AWS CloudWatch; 2-of-3 hourly datapoints; missing data treated as breaching; ALARM and OK actions to the evidence-alert topic",
        "iiw_asset_type": "Metric Alarm (CloudWatch)",
    },
    "message_queue": {
        "function": "Dead-letter queue for failed asynchronous invocations of the compliance and watchdog Lambdas",
        "diagram_label": "SQS dead-letter queue",
        "public": False,
        "baseline_configuration": "AWS SQS; SSE-SQS managed encryption; 14-day retention",
        "iiw_asset_type": "Message Queue (SQS)",
    },
    "kv_table": {
        "function": "Terraform state lock for the application and bootstrap stacks (one lock item per run; no state contents)",
        "diagram_label": "DynamoDB Terraform state lock",
        "public": False,
        "baseline_configuration": "AWS DynamoDB; on-demand capacity; point-in-time recovery; AWS-owned-key encryption at rest; lock-item access granted to the CI plan and deploy roles and the operators group",
        "iiw_asset_type": "Key-Value Table (DynamoDB)",
    },
    "external_service": {
        "function": "External service in boundary per ROT #2 (affects CIA without separate FedRAMP ATO)",
        "diagram_label": "External service",
        "public": True,
        "baseline_configuration": "Public service; configuration governed by upstream provider; verification mechanism noted in attributes",
        "iiw_asset_type": "External Service (no FedRAMP ATO)",
    },
    "api_gateway": {
        "function": "HTTP API fronting the Silk Reeling app Lambda (TLS termination, request routing, throttling)",
        "diagram_label": "API Gateway (HTTP)",
        "public": True,
        "baseline_configuration": "API Gateway v2 HTTP API; managed-interface SC-7 boundary; stage throttling + access logging (Task 3)",
        "iiw_asset_type": "API Gateway (HTTP API)",
    },
    "secrets_manager": {
        "function": "Secrets Manager secret holding an application credential",
        "diagram_label": "Secrets Manager",
        "public": False,
        "baseline_configuration": "AWS Secrets Manager; KMS-encrypted at rest; rotation per disposition",
        "iiw_asset_type": "Secret (Secrets Manager)",
    },
    "kms_key": {
        "function": "Customer-managed KMS key for at-rest encryption / asymmetric signing",
        "diagram_label": "KMS key",
        "public": False,
        "baseline_configuration": "Customer-managed CMK; FIPS 140-validated module; key policy in main.tf",
        "iiw_asset_type": "KMS Key (customer-managed)",
    },
    "identity_provider": {
        "function": "Cognito user pool gating the Silk Reeling app (admin-create users, required TOTP MFA, OAuth2 PKCE Hosted UI; issues the JWTs the API Gateway authorizer validates)",
        "diagram_label": "Cognito user pool",
        "public": True,
        "baseline_configuration": "AWS Cognito user pool; MFA ON (software-token/TOTP), admin-create-only, 14-char password policy; public PKCE app client (no secret); Hosted-UI domain (Task 3)",
        "iiw_asset_type": "Identity Provider (Cognito user pool)",
    },
    "iam_group": {
        "function": "IAM group for the human operator(s); read-only standing access, writes only through the MFA-gated operator-admin role (DEC-026)",
        "diagram_label": "IAM — operators group",
        "public": False,
        "baseline_configuration": "Bootstrap module; group-attached managed policies; human members (console password) authenticate with MFA (POAM-025); machine members authenticate with access keys and have no console password. IAM administration sits on the operator-admin role, assumed with MFA (DEC-026).",
        "iiw_asset_type": "IAM Group",
    },
    "iam_user": {
        "function": "IAM user; its permissions come only from its groups",
        "diagram_label": "IAM — user",
        "public": False,
        "baseline_configuration": "Bootstrap module (iam-users.tf); no policies on the user, permissions from group membership; access keys created and rotated by the operator, outside Terraform state.",
        "iiw_asset_type": "IAM User",
    },
    "oidc_provider": {
        "function": "GitHub Actions OIDC identity provider trusted by the CI/CD deploy role (workload identity; replaced long-lived keys per POAM-001)",
        "diagram_label": "IAM — GitHub OIDC provider",
        "public": False,
        "baseline_configuration": "Bootstrap module; trusts token.actions.githubusercontent.com; deploy role trust policy restricts sub to this repo's reviewer-gated prod environment; pull-request and main-branch checks use a separate read-only plan role. Read-only assessment IAM tracked as POAM-027.",
        "iiw_asset_type": "OIDC Identity Provider (IAM)",
    },
}


# Per-RESOURCE IIW text, keyed by (component type, Terraform resource name). The
# type defaults above describe the first resource of each type; where a type
# now has several resources doing different jobs, the per-type text mislabeled
# them (the Silk Reeling app and the evidence watchdog both read as the "runtime
# KSI emitter", and the log and CloudTrail buckets as site-content origins).
# Anything not listed here keeps the type default.
IIW_OVERRIDES = {
    ("function", "silk_reeling"): {
        "function": "Silk Reeling Mirror application backend (Cognito-gated Tai Chi coaching API)",
        "diagram_label": "Lambda — Silk Reeling app",
    },
    ("function", "evidence_watchdog"): {
        "function": "Hourly evidence SLA watchdog; publishes evidence-age and nightly-result metrics for the alarms",
        "diagram_label": "Lambda — evidence SLA watchdog",
    },
    ("event_schedule", "evidence_watchdog"): {
        "function": "Hourly trigger for the evidence SLA watchdog Lambda",
    },
    ("iam_role", "silk_reeling"): {
        "function": "IAM role assumed by the Silk Reeling app Lambda",
    },
    ("iam_role", "evidence_watchdog"): {
        "function": "IAM role assumed by the evidence SLA watchdog Lambda",
    },
    ("iam_role", "lambda_opa"): {
        "function": "IAM role assumed by the runtime KSI emitter Lambda",
    },
    # The read-only group shares the group type with operators; without this it
    # inherited the operators' "IAM administration" text.
    ("iam_group", "read_only"): {
        "function": "IAM group granting read-only access (ReadOnlyAccess, with denies on secret values and CMK decryption)",
        "diagram_label": "IAM — read-only group",
        "baseline_configuration": "Bootstrap module; group-attached ReadOnlyAccess plus explicit denies; human members (console password) authenticate with MFA; machine members authenticate with access keys and have no console password.",
    },
    ("iam_role", "deploy"): {
        "function": "CI deploy role (reviewer-gated prod environment)",
    },
    ("iam_group", "corroboration"): {
        "function": "IAM group for the independent corroboration collector (SecurityAudit plus metadata reads)",
        "diagram_label": "IAM — corroboration collector group",
        "baseline_configuration": "Bootstrap module; group-attached SecurityAudit plus a metadata-only supplement; no secret values, decryption or object contents.",
    },
    ("iam_user", "operator"): {
        "function": "The human operator's IAM user (operators group; access key and MFA device, no console password)",
        "diagram_label": "IAM — operator user",
    },
    ("iam_user", "read_only"): {
        "function": "Read-only machine user (read-only group; access key, no console password)",
        "diagram_label": "IAM — read-only user",
    },
    ("iam_user", "corroboration_collector"): {
        "function": "Machine user for the independent corroboration collector (corroboration-collector group; access key, no console password)",
        "diagram_label": "IAM — corroboration collector user",
    },
    ("iam_role", "plan"): {
        "function": "Read-only plan role for pull-request and main-branch checks",
    },
    ("iam_role", "evidence_nightly"): {
        "function": "Nightly evidence workflow role",
    },
    ("object_store", "logs"): {
        "function": "Access-log bucket for the site bucket and CDN",
        "diagram_label": "S3 access-log bucket",
        "baseline_configuration": "AWS S3; versioning, SSE-S3 (AES-256) and public access block; bucket policy admits only S3 server-access and CloudFront log delivery, and denies non-TLS access",
    },
    ("object_store", "cloudtrail"): {
        "function": "Delivery bucket for the account's CloudTrail management-event trail",
        "diagram_label": "S3 CloudTrail delivery bucket",
        "baseline_configuration": "AWS S3; versioning, SSE-S3 (AES-256) and public access block; bucket policy grants CloudTrail delivery and denies non-TLS access",
    },
    # The Terraform state bucket (bootstrap stack). Without this it inherited
    # the site bucket's text and read as a content origin.
    ("object_store", "tfstate"): {
        "function": "Remote Terraform state for the application and bootstrap stacks",
        "diagram_label": "S3 Terraform state bucket",
        "baseline_configuration": "AWS S3; versioning, SSE-S3 (AES-256) and public access block; bucket policy denies non-TLS access; locking in DynamoDB",
    },
    ("log_group", "silk_apigw"): {
        "function": "CloudWatch log group for the Silk Reeling API Gateway access logs",
    },
}



# Policy fields that IAM accepts as either a string or a list, and whose order
# carries no meaning.
_POLICY_SETS = ("Action", "NotAction", "Resource", "NotResource")


def _as_sorted(v):
    """A string-or-list value as a list, deduplicated and sorted by its JSON text."""
    items = v if isinstance(v, list) else [v]
    keyed = {json.dumps(i, sort_keys=True, separators=(",", ":"), ensure_ascii=False): i for i in items}
    return [keyed[k] for k in sorted(keyed)]


def normalized_policy(doc):
    """An IAM policy in a form that two equivalent documents share: string-or-
    list fields become sorted lists, principals and condition values likewise.
    Terraform keeps a live policy that is equivalent to its configuration but
    formatted differently, so the raw text cannot be compared; this can.
    infrastructure/lambda/status.js (normalizePolicy) must give the same
    result; tests/system/test_policy_hash_parity.py checks both against one set of
    documents."""
    doc = json.loads(doc) if isinstance(doc, str) else doc
    stmts = doc.get("Statement")
    out = []
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if not isinstance(st, dict):
            out.append(st)
            continue
        st = dict(st)
        for k in _POLICY_SETS:
            if k in st:
                st[k] = _as_sorted(st[k])
        for k in ("Principal", "NotPrincipal"):
            if isinstance(st.get(k), dict):
                st[k] = {kind: _as_sorted(v) for kind, v in st[k].items()}
        if isinstance(st.get("Condition"), dict):
            st["Condition"] = {op: {key: _as_sorted(v) for key, v in (body or {}).items()}
                               for op, body in st["Condition"].items()}
        out.append(st)
    return {**doc, "Statement": out}


def policy_sha256(doc):
    """SHA-256 over the redacted, normalized, canonically serialized policy. A
    body that is not JSON is hashed as its raw text, so it can never match a
    live policy and the runtime check reports it as drift."""
    try:
        text = json.dumps(normalized_policy(doc), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (ValueError, AttributeError):
        text = doc if isinstance(doc, str) else json.dumps(doc, sort_keys=True)
    return hashlib.sha256(_redact.redact_text(text).encode()).hexdigest()


GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"


def trusted_principals(trust_policy):
    """The principals an IAM role's trust policy allows, without ARNs or account
    numbers: "service:<service>", "federated:<OIDC provider host or SAML name>",
    "aws-account" or "any". None when the policy cannot be read."""
    try:
        doc = json.loads(trust_policy) if isinstance(trust_policy, str) else trust_policy
        stmts = doc["Statement"]
    except (TypeError, ValueError, KeyError):
        return None
    out = set()
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        pr = st.get("Principal")
        if pr == "*":
            out.add("any")
            continue
        if not isinstance(pr, dict):
            return None
        for kind, vals in pr.items():
            for v in vals if isinstance(vals, list) else [vals]:
                v = str(v)
                if kind == "Service":
                    out.add(f"service:{v}")
                elif kind == "Federated":
                    out.add("federated:" + re.sub(r"^arn:aws[a-z-]*:iam::[0-9]*:(oidc-provider|saml-provider)/", "", v))
                elif kind == "AWS":
                    out.add("any" if v == "*" else "aws-account")
                else:
                    return None
    return sorted(out) or None


def iam_role_text(principals, module_dir):
    """IIW text for a role, from what its trust policy says."""
    if principals == [f"federated:{GITHUB_OIDC_HOST}"]:
        return {"function": "IAM role assumed by GitHub Actions through OIDC",
                "diagram_label": "IAM — GitHub Actions role",
                "baseline_configuration": f"Trust policy bound to the GitHub OIDC provider ({GITHUB_OIDC_HOST}); "
                                          f"audience and subject restricted by condition; no AWS service principal; "
                                          f"inline policies hashed in attributes (bodies in {module_dir})"}
    if principals and len(principals) == 1 and principals[0].startswith("service:"):
        svc = principals[0].split(":", 1)[1]
        text = {"baseline_configuration": f"Trust policy bound to {svc}; inline policy hashed in attributes "
                                          f"(body in {module_dir})"}
        if svc == "lambda.amazonaws.com":
            text.update(function="IAM role assumed by a Lambda function", diagram_label="IAM — Lambda role")
        return text
    return {}


def apply_derived_text(component, derived):
    """Derived text fills what a per-resource override does not set."""
    override = IIW_OVERRIDES.get((component["type"], component["attributes"].get("tf_name")), {})
    for key, value in derived.items():
        if key not in override:
            component["attributes"].setdefault(key, value)


def apply_iiw_defaults(component):
    """Stamp IIW-mapped attribute keys onto a component per its type.

    These attributes carry the fields the FedRAMP Integrated Inventory
    Workbook (Appendix M) requires. They live in component.attributes
    because the schema treats attributes as free-form (additionalProperties),
    and projecting into IIW shape is a downstream concern that does not
    require a schema change.
    """
    defaults = IIW_DEFAULTS.get(component["type"])
    if defaults is None:
        return
    component.setdefault("attributes", {})
    override = IIW_OVERRIDES.get((component["type"], component["attributes"].get("tf_name")), {})
    for key, value in {**defaults, **override}.items():
        component["attributes"].setdefault(key, value)


# Per-RESOURCE categorization, keyed like CLASSIFICATION_OVERRIDES, for a
# resource whose job differs from the rest of its type. The Terraform state
# bucket is an object_store, but it holds resource attributes (some sensitive)
# for both stacks rather than public site content, so its confidentiality is
# MODERATE and it talks to CI and the operator, not the CDN.
MAS_OVERRIDES = {
    # The Silk Reeling app Lambda handles signed-in users' requests, so its
    # confidentiality is MODERATE (DataSensitivity internal), unlike the
    # compliance and watchdog Lambdas, which handle configuration only.
    ("function", "silk_reeling"): {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
    },
    # Its HTTP API (and stage) carries those same requests to it, so the same
    # confidentiality. It is still internet-reachable (a separate axis).
    ("api_gateway", "silk_reeling"): {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
    },
    ("object_store", "tfstate"): {
        "security_category": {"confidentiality": "moderate", "integrity": "moderate", "availability": "low"},
        "information_flow": [
            {"direction": "inbound", "counterparty": "github-actions", "channel": "tls-1.2", "data_class": "configuration"},
            {"direction": "outbound", "counterparty": "github-actions", "channel": "tls-1.2", "data_class": "configuration"},
            {"direction": "inbound", "counterparty": "operator", "channel": "tls-1.2", "data_class": "configuration"},
        ],
    },
}


def apply_mas_defaults(component):
    """Stamp security_category and information_flow onto a component per its type.

    The schema requires both fields on every component. The defaults table
    above is the system-level categorization decision; passing through here
    makes that decision explicit and auditable rather than implicit.
    """
    defaults = MAS_DEFAULTS.get(component["type"])
    if defaults is None:
        # Unknown type: assign conservative not-applicable / empty so the
        # signal still validates against the schema. The schema's enum on
        # component.type will catch genuinely unknown types upstream.
        component["security_category"] = {
            "confidentiality": "not-applicable",
            "integrity": "not-applicable",
            "availability": "not-applicable",
        }
        component["information_flow"] = []
        return
    override = MAS_OVERRIDES.get(
        (component["type"], component.get("attributes", {}).get("tf_name")), {})
    merged = {**defaults, **override}
    component["security_category"] = dict(merged["security_category"])
    component["information_flow"] = [dict(f) for f in merged["information_flow"]]


# =============================================================================
# RESOURCE-LEVEL CLASSIFICATION TAGS (see docs/policies/resource-tagging-standard.md)
# =============================================================================
# The governed asset-tagging standard. Every component carries six tags from
# which the VDR PAIN classifier derives the CVSS Environmental requirements
# (CR/IR/AR), the internet-reachability axis (IRV), and the multi-agency scope
# flag (m). The tag is the single source of truth; the risk inputs are derived,
# not separately tagged.
#
# data_sensitivity is kept consistent with the MAS FIPS-199 confidentiality
# category above (low -> public, moderate -> internal) so the two cannot drift.
# The one exception is the Silk Reeling user pool, which holds email addresses
# (PII; DATA_SENSITIVITY_OVERRIDES). No resource holds CUI. agency_scope is
# SIMULATED "multi" (no agency uses the offering; m is 1 for the demonstration).
# owner is a governed ROLE label, never a personal identifier (public repo).
OPERATOR_ROLE = "platform-operator"

# data_sensitivity and mission_criticality are DERIVED from the component's
# FIPS-199 categorization (security_category, set by apply_mas_defaults) so they
# can never drift from it. data_sensitivity tracks confidentiality;
# mission_criticality is the high-water mark of integrity and availability.
_CONF_TO_SENSITIVITY = {"not-applicable": "public", "low": "public",
                        "moderate": "internal", "high": "cui"}
_CAT_ORDINAL = {"not-applicable": 0, "low": 0, "moderate": 1, "high": 2}
# FIPS-199 has three levels and the method four tiers (REQ-PAI-3): high maps to
# critical; the high tier is set only by declaration (operator, 2026-12-15).
_ORDINAL_TO_CRITICALITY = {0: "low", 1: "moderate", 2: "critical"}

# Per-component-TYPE baseline for the two axes that are NOT derivable from the
# FIPS-199 categorization: internet reachability and the role-lens archetype.
# internet_reachable here is the type default; the per-resource overrides below
# correct the cases that differ (notably the two Lambdas, which share the
# "function" type but differ on reachability).
CLASSIFICATION_DEFAULTS = {
    #                       internet_reachable  archetype
    "object_store":        (False,              "internal-tooling"),
    "cdn_distribution":    (True,               "public-edge"),
    "function":            (False,              "app-tier"),
    "npm_package":         (False,              "app-tier"),
    "pypi_package":        (False,              "app-tier"),
    "html_artifact":       (True,               "public-edge"),
    "dns_zone":            (True,               "platform-foundation"),
    "tls_certificate":     (False,              "platform-foundation"),
    "event_schedule":      (False,              "internal-tooling"),
    "iam_role":            (False,              "identity-secrets"),
    "iam_policy":          (False,              "identity-secrets"),
    "audit_log_trail":     (False,              "security-tooling"),
    "access_analyzer":     (False,              "security-tooling"),
    "security_hub":        (False,              "security-tooling"),
    "threat_detector":     (False,              "security-tooling"),
    "account":             (False,              "identity-secrets"),
    "log_group":           (False,              "security-tooling"),
    "external_service":    (False,              "internal-tooling"),
    "api_gateway":         (True,               "public-edge"),
    "secrets_manager":     (False,              "identity-secrets"),
    "kms_key":             (False,              "identity-secrets"),
    "identity_provider":   (True,               "identity-secrets"),
    "notification_topic":  (False,              "security-tooling"),
    "metric_alarm":        (False,              "security-tooling"),
    "message_queue":       (False,              "security-tooling"),
    "kv_table":            (False,              "platform-foundation"),
    "oidc_provider":       (False,              "identity-secrets"),
    "iam_group":           (False,              "identity-secrets"),
    "iam_user":            (False,              "identity-secrets"),
}

# Per-RESOURCE overrides keyed by (component type, Terraform resource name).
# Keying on type as well as name matters: many resources share a tf_name (the
# Silk Reeling Lambda, API, Cognito pool, authorizer are all "silk_reeling"), so
# a name-only key would bleed one resource's override onto its siblings. These
# adjust only the non-derived axes (reachability, archetype) for asset-level
# exceptions a type default cannot express; they mirror exactly what real
# per-resource AWS tags will carry (PR-D). data_sensitivity / mission_criticality
# are never overridden here — they derive from the categorization, by design.
CLASSIFICATION_OVERRIDES = {
    # The public Silk Reeling app Lambda is reachable through its API Gateway;
    # the internal compliance Lambda (opa_compliance) is EventBridge-only and
    # stays not-reachable. Both are stated explicitly so neither relies on the
    # "function" type default by accident.
    ("function", "silk_reeling"):  {"internet_reachable": True},
    ("function", "opa_compliance"): {"internet_reachable": False, "archetype": "security-tooling"},
    # The evidence SLA watchdog is EventBridge-only security tooling, like
    # opa_compliance; it reads the site bucket over the AWS API, not the web.
    ("function", "evidence_watchdog"): {"internet_reachable": False, "archetype": "security-tooling"},
    # The log and CloudTrail-delivery buckets are security-tooling by role,
    # unlike the site bucket which serves public content under the
    # object_store default.
    ("object_store", "logs"): {"archetype": "security-tooling"},
    ("object_store", "cloudtrail"): {"archetype": "security-tooling"},
    # The Terraform state bucket is part of the platform the rest is built on.
    ("object_store", "tfstate"): {"archetype": "platform-foundation"},
}

# Data classes the FIPS-199 derivation cannot express. The Silk Reeling user pool
# holds each user's email address, which is PII under OMB's definition (NIST SP
# 800-122 sec. 2.1 lists email address). Its users are the operator's own test
# accounts, standing in for agency users; email only, low confidentiality impact
# (SP 800-122 sec. 3.3). Declared by the ISSO, 2026-12-15.
DATA_SENSITIVITY_OVERRIDES = {
    ("identity_provider", "silk_reeling"): "pii",
}

# Types that are themselves where internet traffic lands (the method's Figure 6
# public-edge). A reachable component of any other type is reached through one of
# these, so it is public-backed; an unreachable one is internal.
FRONT_DOOR_TYPES = frozenset({"cdn_distribution", "api_gateway", "identity_provider", "dns_zone"})

# Exposure intents the reachability flag cannot express: the site bucket has no
# path of its own (internet_reachable false) but backs CloudFront.
EXPOSURE_INTENT_OVERRIDES = {
    ("object_store", "website"): "public-backed",
}

# Agency scope is SIMULATED: the proof of concept rates its findings as if the
# offering served several agencies (operator, 2026-12-15). No agency uses it.
SIMULATED_AGENCY_SCOPE = "multi"


def exposure_intent(ctype, tf_name, internet_reachable):
    """The method's exposure intent (Figure 6): public-edge, public-backed or internal."""
    override = EXPOSURE_INTENT_OVERRIDES.get((ctype, tf_name))
    if override:
        return override
    if not internet_reachable:
        return "internal"
    return "public-edge" if ctype in FRONT_DOOR_TYPES else "public-backed"


# Conservative fail-safe for an untagged/unknown-type resource: assume the worst
# so it scores loudly and surfaces for classification (never lowers risk).
CLASSIFICATION_FAILSAFE = {
    "data_sensitivity": "cui",
    "mission_criticality": "critical",
    "internet_reachable": True,
    "archetype": "unclassified",
}


def apply_classification_defaults(component):
    """Stamp the governed classification tags onto component.attributes.

    data_sensitivity and mission_criticality are derived from the component's
    FIPS-199 security_category (set by apply_mas_defaults) so they cannot drift.
    internet_reachable and archetype come from the per-type baseline, then any
    per-resource override keyed by attributes.tf_name. An unknown type resolves
    to the conservative fail-safe. exposure_intent follows reachability and type
    (Figure 6). agency_scope is simulated multi-agency, and owner a system-wide
    constant. The user pool's data class is PII (DATA_SENSITIVITY_OVERRIDES). Lives under attributes (free-form by schema) — no schema
    change needed.
    """
    component.setdefault("attributes", {})
    base = CLASSIFICATION_DEFAULTS.get(component["type"])
    if base is None:
        classification = dict(CLASSIFICATION_FAILSAFE)
    else:
        cat = component.get("security_category") or {}
        conf = cat.get("confidentiality", "not-applicable")
        integ = _CAT_ORDINAL.get(cat.get("integrity", "not-applicable"), 0)
        avail = _CAT_ORDINAL.get(cat.get("availability", "not-applicable"), 0)
        internet_reachable, archetype = base
        classification = {
            "data_sensitivity": _CONF_TO_SENSITIVITY.get(conf, "cui"),
            "mission_criticality": _ORDINAL_TO_CRITICALITY[max(integ, avail)],
            "internet_reachable": internet_reachable,
            "archetype": archetype,
        }
        key = (component["type"], component["attributes"].get("tf_name"))
        override = CLASSIFICATION_OVERRIDES.get(key)
        if override:
            classification.update(override)
        if key in DATA_SENSITIVITY_OVERRIDES:
            classification["data_sensitivity"] = DATA_SENSITIVITY_OVERRIDES[key]
    classification["exposure_intent"] = (
        "public-edge" if base is None else
        exposure_intent(component["type"], component["attributes"].get("tf_name"),
                        classification["internet_reachable"]))
    # Simulated for the demonstration: several agencies (m == 1). No agency uses it.
    classification["agency_scope"] = SIMULATED_AGENCY_SCOPE
    classification["owner"] = OPERATOR_ROLE
    component["attributes"]["classification"] = classification


# Who classified the data and who judged the criticality (REQ-PAI-3), read from
# the resource's own tags as Terraform applied them. A component whose resource
# carries no such tag records none, and the method publishes it as not recorded.
CLASSIFICATION_AUTHOR_TAGS = {"data_classified_by": "DataClassifiedBy",
                              "criticality_judged_by": "CriticalityJudgedBy"}


# Who judged criticality for the types that carry no CriticalityJudgedBy tag as
# built here: IAM groups, inline and group policies, and the Security Hub account
# take no tags, and the DNS zone and certificate are read as data sources. The
# ISSO judged them (operator, 2026-12-16); the tier each is rated at is its
# declared tier raised by what it can act on, published as tier_basis (REQ-PAI-8).
CRITICALITY_JUDGED_BY_TYPE = {t: "isso" for t in
                              ("iam_group", "iam_policy", "dns_zone", "tls_certificate", "security_hub")}


def apply_classification_authors(component, values):
    tags = (values or {}).get("tags_all") or (values or {}).get("tags") or {}
    cls = component["attributes"]["classification"]
    for key, tag in CLASSIFICATION_AUTHOR_TAGS.items():
        if isinstance(tags.get(tag), str) and tags[tag]:
            cls[key] = tags[tag]
    if not cls.get("criticality_judged_by") and component.get("type") in CRITICALITY_JUDGED_BY_TYPE:
        cls["criticality_judged_by"] = CRITICALITY_JUDGED_BY_TYPE[component["type"]]


# =============================================================================
# HELPERS
# =============================================================================


def run_terraform(args):
    """Run a terraform subcommand and return parsed JSON, or None on failure."""
    try:
        result = subprocess.run(
            ["terraform", *args],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(result.stdout)
    except (subprocess.CalledProcessError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"warning: terraform {' '.join(args)} failed: {exc}", file=sys.stderr)
        return None


def component_id_for_cloud(tf_resource_name, normalized_type):
    return f"{CSP}::{normalized_type}::{tf_resource_name}"


def component_id_for_npm(name, version):
    return f"npm::{name}@{version}"


def npm_purl(name, version):
    """Build a canonical npm PURL per the package-url spec.

    A scoped package puts the scope in the namespace with the leading "@"
    percent-encoded, e.g. pkg:npm/%40smithy/is-array-buffer@2.2.0. This is what
    Syft, Trivy, and other tooling emit, so two tools naming the same package
    produce bit-identical PURLs and join cleanly. Emitting an unencoded "@"
    (pkg:npm/@smithy/...) is non-canonical and breaks that join.
    """
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:npm/{scope.replace('@', '%40')}/{pkg}@{version}"
    return f"pkg:npm/{name}@{version}"


def component_id_for_sbom(ecosystem, name, version):
    # Mirror component_id_for_npm's "<ecosystem>::<name>@<version>" shape, but
    # key on the purl's ecosystem (pypi, npm, ...) so PyPI and npm components
    # ingested from a CycloneDX SBOM stay addressable and don't collide.
    return f"{ecosystem}::{name}@{version}"


def purl_ecosystem(purl):
    """Return the ecosystem segment of a PURL, e.g. 'pypi' from 'pkg:pypi/numpy@1.0'.

    Returns None for anything that isn't a well-formed 'pkg:<ecosystem>/...' PURL.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = purl[len("pkg:"):]
    eco = rest.split("/", 1)[0].strip()
    return eco or None


def component_id_for_html(rel_path):
    return f"html::{rel_path}"


# =============================================================================
# COMPONENT BUILDERS
# =============================================================================


def build_cloud_components(tf_state, tf_outputs, module_dir="infrastructure/main.tf"):
    """Walk Terraform state into normalized cloud components.

    module_dir names where this state's resources are declared; the IAM text
    points reviewers there for the hashed policy bodies.

    Resources with their own slot in the schema's type enum become components.
    Resources in ATTRIBUTE_PARENTS get folded into the parent's attributes so
    a portfolio consumer sees one bucket with encryption/versioning/etc., not
    five separate things to reconcile.
    """
    components_by_id = {}
    state_resources = []

    if tf_state and "values" in tf_state:
        root = tf_state["values"].get("root_module", {})
        state_resources = root.get("resources", [])
        # Recurse into child modules if any exist (this repo has none today).
        for child in root.get("child_modules", []) or []:
            state_resources.extend(child.get("resources", []))

    unknown = sorted({r.get("address") or r.get("type") for r in state_resources
                      if r.get("mode", "managed") == "managed"
                      and r.get("type") not in TYPE_BY_TF_TYPE
                      and r.get("type") not in ATTRIBUTE_PARENTS
                      and r.get("type") not in NOT_COMPONENTS})
    if unknown:
        sys.exit(f"build-ksi-signal: {module_dir} has resource types the inventory does not classify: "
                 f"{', '.join(unknown)}. Add each type to TYPE_BY_TF_TYPE, ATTRIBUTE_PARENTS or NOT_COMPONENTS.")

    # First pass: create the primary components.
    principal_ids = {}  # (normalized type, IAM name) -> component_id, for the policy pass below
    for r in state_resources:
        tf_type = r.get("type")
        tf_name = r.get("name")
        if tf_type not in TYPE_BY_TF_TYPE:
            continue
        normalized = TYPE_BY_TF_TYPE[tf_type]
        # A for_each resource (string index) is several resources under one
        # name; the key keeps their ids distinct. count indexes (int) stay out
        # of the id so existing component ids do not change.
        tf_index = r.get("index")
        id_name = f"{tf_name}[{tf_index}]" if isinstance(tf_index, str) else tf_name
        cid = component_id_for_cloud(id_name, normalized)
        values = r.get("values", {}) or {}

        attrs = {
            "tf_address": r.get("address"),
            "tf_type": tf_type,
            "tf_name": tf_name,
        }
        if isinstance(tf_index, str):
            attrs["tf_index"] = tf_index
        if normalized in ("iam_group", "iam_role", "iam_user") and values.get("name"):
            principal_ids[(normalized, values["name"])] = cid
        # The names a distribution serves, so a finding that names a URL (a DAST
        # finding) can be placed on the distribution that answers it.
        if normalized == "cdn_distribution" and values.get("aliases"):
            attrs["aliases"] = sorted(a for a in values["aliases"] if isinstance(a, str))
        # The cryptographic facts the Bill of Materials (scripts/build-cbom.py)
        # reads from the inventory: a key's spec and usage, and the TLS policy a
        # distribution serves. Metadata only.
        if normalized == "kms_key":
            for src, dst in (("customer_master_key_spec", "key_spec"), ("key_usage", "key_usage"),
                             ("enable_key_rotation", "key_rotation")):
                if values.get(src) is not None:
                    attrs[dst] = values[src]
        if normalized == "cdn_distribution":
            vc = (values.get("viewer_certificate") or [{}])[0] or {}
            if vc.get("minimum_protocol_version"):
                attrs["tls_min_version"] = vc["minimum_protocol_version"]
        # Pull a few common, non-sensitive identifying attributes if present.
        for key in ("region", "runtime", "function_name", "id", "domain_name"):
            if key in values and values[key] is not None:
                attrs[key] = values[key]

        # Per-resource ARN first: each resource's identity comes from its OWN
        # state block (values["arn"]), never from a shared whole-stack output —
        # two Lambdas in the same state would otherwise both receive the single
        # `lambda_function_arn` output and collide on native_id. The output is
        # only a fallback when the state block carries no ARN, and conditional
        # outputs can hold sentinel strings ("Not created"), so anything that
        # does not look like an ARN is rejected outright.
        def _output_arn(name):
            v = (tf_outputs or {}).get(name, {}).get("value")
            return v if isinstance(v, str) and v.startswith("arn:") else None

        native_id = None
        if normalized == "object_store":
            native_id = values.get("arn") or _output_arn("s3_bucket_arn")
        elif normalized == "cdn_distribution":
            native_id = values.get("arn") or _output_arn("cloudfront_distribution_arn")
        elif normalized == "function":
            native_id = values.get("arn") or _output_arn("lambda_function_arn")
        elif normalized == "dns_zone":
            native_id = values.get("arn") or values.get("zone_id") or values.get("id")
        elif normalized == "iam_policy":
            # Managed policies (aws_iam_policy) carry their own ARN. Inline
            # policies (aws_iam_role_policy) do not — synthesize an ID from the
            # role-name plus policy-name pair so the component is addressable.
            if values.get("arn"):
                native_id = values["arn"]
            else:
                role_name = values.get("role") or values.get("role_name") or "unknown"
                policy_name = values.get("name") or "inline"
                native_id = f"iam-role-policy::{role_name}/{policy_name}"
        else:
            # Generic path for tls_certificate, event_schedule, iam_role,
            # audit_log_trail, log_group: most carry an `arn` attribute.
            native_id = values.get("arn") or values.get("id")

        # Sensitive-content hashing: IAM policy bodies are NOT included in the
        # canonical inventory directly; only their SHA-256 hash. The hash is
        # taken over the redacted, normalized body (policy_sha256;
        # scripts/_redact.py): the Terraform that
        # produces it is public, so a hash over the account ID would let anyone
        # recover it by trying every twelve-digit number. The full body
        # is reviewable in infrastructure/main.tf for anyone with repo access.
        # Same treatment for IAM role trust policies.
        derived_text = {}
        if normalized == "iam_role":
            trust_policy = values.get("assume_role_policy")
            if trust_policy is not None:
                attrs["trust_policy_sha256"] = policy_sha256(trust_policy)
                principals = trusted_principals(trust_policy)
                if principals:
                    attrs["trusted_principals"] = principals
                derived_text = iam_role_text(principals, module_dir)
            attrs["role_name"] = values.get("name")
        if normalized == "iam_policy":
            policy_body = values.get("policy")
            if policy_body is not None:
                attrs["policy_document_sha256"] = policy_sha256(policy_body)
            attrs["policy_name"] = values.get("name")
            attrs["attached_to_role"] = values.get("role") or values.get("role_name")
            if attrs["attached_to_role"]:
                derived_text = {"function": f"Inline policy on role {attrs['attached_to_role']}",
                                "baseline_configuration": f"Inline policy on role {attrs['attached_to_role']}; body "
                                                          f"hashed in attributes (body in {module_dir})"}

        component = {
            "component_id": cid,
            "type": normalized,
            "resource_type": CFN_TYPE_BY_NORMALIZED.get(normalized),
            "attributes": attrs,
        }
        if native_id:
            component["native_id"] = native_id
        apply_mas_defaults(component)
        apply_derived_text(component, derived_text)
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        apply_classification_authors(component, values)
        components_by_id[cid] = component

    # Second pass: fold attribute resources into their parent.
    for r in state_resources:
        tf_type = r.get("type")
        if tf_type not in ATTRIBUTE_PARENTS:
            continue
        parent_type = ATTRIBUTE_PARENTS[tf_type]
        # A bucket setting names its bucket, so it folds into that bucket and no
        # other: taking the first bucket put every bucket's settings on whichever
        # one the state listed first. A setting whose bucket is not in this state
        # is left out rather than put on the wrong bucket. Other parent types
        # still take the first of their type (one distribution, one API, ...).
        bucket = (r.get("values") or {}).get("bucket") if parent_type == "object_store" else None
        for cid, comp in components_by_id.items():
            if comp["type"] != parent_type:
                continue
            if parent_type == "object_store" and comp.get("native_id") != f"arn:aws:s3:::{bucket}":
                continue
            short_attr_key = tf_type.replace(f"aws_{parent_type.split('_')[0]}_", "")
            comp.setdefault("attributes", {}).setdefault("config", {})[short_attr_key] = (
                r.get("values", {})
            )
            break

    # Third pass: the policies each IAM principal carries. Inline group and user
    # policies and policy attachments are not components (NOT_COMPONENTS), but a
    # scanner reports its findings against them; recording them on the group,
    # role or user lets such a finding name the principal it affects. A binding
    # whose principal is not in this state is left out, never guessed.
    for r in state_resources:
        kind = POLICY_BINDINGS.get(r.get("type"))
        if not kind or r.get("mode", "managed") != "managed":
            continue
        normalized, name_key = kind
        values = r.get("values") or {}
        cid = principal_ids.get((normalized, values.get(name_key)))
        if not cid:
            continue
        entry = {"tf_address": r.get("address")}
        if isinstance(values.get("policy_arn"), str):
            entry["policy_arn"] = values["policy_arn"]
        components_by_id[cid]["attributes"].setdefault("policies", []).append(entry)
    for comp in components_by_id.values():
        if comp["attributes"].get("policies"):
            comp["attributes"]["policies"].sort(key=lambda e: e["tf_address"] or "")

    return list(components_by_id.values())


# Resources that bind a policy to an IAM principal: type -> (the principal's
# normalized type, the attribute naming it). Each is in NOT_COMPONENTS.
POLICY_BINDINGS = {
    "aws_iam_group_policy": ("iam_group", "group"),
    "aws_iam_group_policy_attachment": ("iam_group", "group"),
    "aws_iam_role_policy_attachment": ("iam_role", "role"),
    "aws_iam_user_policy": ("iam_user", "user"),
    "aws_iam_user_policy_attachment": ("iam_user", "user"),
}

ACCOUNT_IN_ARN = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")


# =============================================================================
# HOLDERS: who holds access to each component (method REQ-LEV-11)
# =============================================================================
# A configuration finding whose check record says "credential" is likely
# exploitable when anyone holding access to its component has an open likely-
# exploitable finding. The holders are read from the IAM policy documents in both
# Terraform states, never guessed:
#   - identity policies (inline role, group and user policies; managed policies
#     attached to a role, group or user), every Allow statement whose Resource
#     matches the component's ARN;
#   - resource policies (bucket, topic and key policies; Lambda permissions)
#     naming an inventoried principal, or a service acting for an inventoried
#     component (aws:SourceArn, or a Lambda permission's source_arn);
#   - role trust policies naming an inventoried principal or OIDC provider, a
#     function's execution role, and group membership.
# Only actions that can change a component or act through it count; reads do
# not (operator decision, 2026-12-15). Holding is transitive through identities:
# whoever can act as a role, user, group or function also holds what it holds. Conditions are ignored, so a holder set
# can only be too large, never too small. A policy whose body is not in either
# state (an attached policy managed outside Terraform, or an AWS-managed policy)
# is read as granting every action on every resource. The root user holds
# everything. A holder that cannot be named (a trust naming anyone, or a principal
# outside the inventory) leaves every component it reaches unresolved: no
# `held_by` is recorded there, and the method reads that as likely exploitable.
IDENTITY_TYPES = ("iam_role", "iam_user", "iam_group", "function", "oidc_provider")
# The actions that let a principal act as an identity it targets.
ACT_AS_ACTIONS = {
    "iam_role": ("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:TagSession"),
    "iam_user": ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"),
    "iam_group": ("iam:AddUserToGroup", "iam:PutGroupPolicy", "iam:AttachGroupPolicy"),
    "function": ("lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration"),
    "oidc_provider": ("iam:UpdateOpenIDConnectProviderThumbprint", "iam:AddClientIDToOpenIDConnectProvider"),
}
RESOURCE_POLICY_TYPES = {"aws_s3_bucket_policy": "bucket", "aws_sns_topic_policy": "arn", "aws_kms_key": "arn"}
UNRESOLVED_HOLDER = None


def _iam_match(pattern, value):
    """IAM wildcard match (* and ?), case-insensitive for actions and exact for ARNs."""
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in str(pattern))
    return re.fullmatch(rx, str(value), flags=re.S) is not None


def _as_list(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def _statements(doc):
    """Allow statements of a policy document as (actions, resources, principals,
    source_arns). NotAction and NotResource read as everything. None when the
    document cannot be read."""
    try:
        d = json.loads(doc) if isinstance(doc, str) else doc
        stmts = _as_list(d["Statement"])
    except (TypeError, ValueError, KeyError):
        return None
    out = []
    for st in stmts:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        actions = ["*"] if "NotAction" in st else [str(a).lower() for a in _as_list(st.get("Action"))]
        resources = ["*"] if "NotResource" in st else [str(r) for r in _as_list(st.get("Resource"))]
        pr = st.get("Principal")
        principals = []
        if pr == "*":
            principals = [("AWS", "*")]
        elif isinstance(pr, dict):
            principals = [(k, str(v)) for k, vals in pr.items() for v in _as_list(vals)]
        sources = []
        for op in (st.get("Condition") or {}).values():
            if isinstance(op, dict):
                for key, vals in op.items():
                    if key.lower() in ("aws:sourcearn", "aws:sourceaccount") or key.lower().endswith(":sourcearn"):
                        sources += [str(v) for v in _as_list(vals)]
        out.append((actions, resources, principals, sources))
    return out


_EVERYTHING: list = [(["*"], ["*"], [], [])]
_ANYONE: list = [(["*"], ["*"], [("AWS", "*")], [])]
# AWS-managed policies whose bodies are not in state but whose kind is known: the
# read and audit policies grant reads on every resource and nothing that acts as
# an identity. Any other policy whose body is absent is read as _EVERYTHING.
_READ_ONLY_MANAGED = {"arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/SecurityAudit"}
_READS: list = [(["*:get*", "*:list*", "*:describe*", "*:batchget*", "*:search*", "*:lookup*", "*:view*"], ["*"], [], [])]


def _read(doc, fallback):
    """A document's statements, or `fallback` when it cannot be read (an empty
    list, a document with no Allow, is read as granting nothing)."""
    stmts = _statements(doc)
    return fallback if stmts is None else stmts


def _service_of(arn):
    parts = str(arn).split(":")
    return parts[2] if len(parts) > 2 else ""


# ARN service -> the action prefixes that act on it, where the two differ.
_ACTION_PREFIXES = {"execute-api": ("execute-api", "apigateway"), "apigateway": ("apigateway",), "iam": ("iam", "sts"),
                    "cloudwatch": ("cloudwatch",), "events": ("events",), "route53": ("route53",)}


def _acts_on(actions, arn):
    """Whether any action could apply to a resource of this ARN's service."""
    prefixes = _ACTION_PREFIXES.get(_service_of(arn), (_service_of(arn),))
    for a in actions:
        service = a.split(":", 1)[0]
        if any(_iam_match(service, pfx) for pfx in prefixes):
            return True
    return False


# Verbs that only read. A principal holds a component only through an action
# that can change it or act through it (write, delete, invoke, assume, decrypt,
# update code): someone who can only read cannot exploit a missing backup, lock
# or log (operator decision, 2026-12-15). A wildcard verb could be a write.
_READ_VERBS = ("get", "list", "describe", "batchget", "search", "lookup", "view", "head", "query", "scan",
               "filter", "select")


def _is_read(action):
    verb = action.split(":", 1)[1] if ":" in action else ""
    return bool(verb) and not verb.startswith("*") and verb.lower().startswith(_READ_VERBS)


def _acting(actions):
    return [a for a in actions if not _is_read(a)]


def _covers(actions, wanted):
    return any(_iam_match(a, w.lower()) for a in actions for w in wanted)


def _resource_matches(pattern, arn):
    """A grant on a bucket's objects is access to the bucket."""
    return _iam_match(pattern, arn) or _iam_match(pattern, arn + "/x")


def apply_holders(components, states):
    """Record `held_by` (component ids) on every component with an ARN, and
    `identities` on the account component. Returns the number of components left
    unresolved. Never records a policy body, an ARN or an account number."""
    resources = [r for s in states if s and "values" in s
                 for m in [s["values"].get("root_module", {})]
                 for r in (m.get("resources", []) + [x for c in m.get("child_modules", []) or []
                                                     for x in c.get("resources", [])])
                 if r.get("mode", "managed") == "managed"]
    by_arn = {str(c["native_id"]): c["component_id"] for c in components
              if str(c.get("native_id") or "").startswith("arn:")}
    ctype = {c["component_id"]: c["type"] for c in components}
    account = next((c for c in components if c["type"] == "account"), None)
    root = account["component_id"] if account else None
    this_account = (ACCOUNT_IN_ARN.match(str(account.get("native_id") or "")) or [None, None])[1] if account else None
    names = {}
    for arn, cid in by_arn.items():
        m = re.match(r"^arn:aws[a-z-]*:iam::\d*:(role|user|group)/(?:.*/)?([^/]+)$", arn)
        if m:
            names[({"role": "iam_role", "user": "iam_user", "group": "iam_group"}[m.group(1)], m.group(2))] = cid
    bodies = {str(r["values"]["arn"]): r["values"].get("policy") for r in resources
              if r.get("type") == "aws_iam_policy" and (r.get("values") or {}).get("arn")}

    access = {}      # target cid -> set of holder cids (or UNRESOLVED_HOLDER)
    acts = {}        # identity cid -> set of cids that can act as it
    grants = {}      # principal cid -> list of statements

    def add(table, target, holder):
        table.setdefault(target, set()).add(holder)

    def principal_of(kind, value):
        """An inventoried component for a policy principal, root for this account's
        root, or UNRESOLVED_HOLDER for anything else."""
        if kind == "Service":
            return "service"
        if kind == "Federated":
            return by_arn.get(value, UNRESOLVED_HOLDER)
        if value == "*":
            return UNRESOLVED_HOLDER
        own = re.match(r"^(?:arn:aws[a-z-]*:iam::)?(\d{12})(?::root)?$", value)
        if own:
            # This account's root delegates to its own IAM policies; another
            # account's root is a principal outside the inventory.
            return root if root and own.group(1) == this_account else UNRESOLVED_HOLDER
        return by_arn.get(value, UNRESOLVED_HOLDER)

    for r in resources:
        t, v = r.get("type"), r.get("values") or {}
        if t == "aws_iam_role_policy":
            cid = names.get(("iam_role", v.get("role")))
            if cid:
                grants.setdefault(cid, []).extend(_read(v.get("policy"), _EVERYTHING))
        elif t in ("aws_iam_group_policy", "aws_iam_user_policy"):
            key = ("iam_group", v.get("group")) if t == "aws_iam_group_policy" else ("iam_user", v.get("user"))
            cid = names.get(key)
            if cid:
                grants.setdefault(cid, []).extend(_read(v.get("policy"), _EVERYTHING))
        elif t in ("aws_iam_role_policy_attachment", "aws_iam_group_policy_attachment", "aws_iam_user_policy_attachment"):
            kind = {"aws_iam_role_policy_attachment": ("iam_role", "role"),
                    "aws_iam_group_policy_attachment": ("iam_group", "group"),
                    "aws_iam_user_policy_attachment": ("iam_user", "user")}[t]
            cid = names.get((kind[0], v.get(kind[1])))
            if cid:
                body = bodies.get(str(v.get("policy_arn")))
                arn = str(v.get("policy_arn"))
                grants.setdefault(cid, []).extend(
                    _read(body, _EVERYTHING) if body else _READS if arn in _READ_ONLY_MANAGED else _EVERYTHING)
        elif t == "aws_iam_role":
            cid = by_arn.get(str(v.get("arn")))
            for inline in _as_list(v.get("inline_policy")):
                if cid and isinstance(inline, dict) and inline.get("policy"):
                    grants.setdefault(cid, []).extend(_read(inline["policy"], _EVERYTHING))
            for _a, _r, principals, _s in _read(v.get("assume_role_policy"), _ANYONE):
                for kind, value in principals:
                    h = principal_of(kind, value)
                    if cid and h != "service":
                        add(acts, cid, h)
        elif t == "aws_iam_user_group_membership":
            user = names.get(("iam_user", v.get("user")))
            for g in _as_list(v.get("groups")):
                group = names.get(("iam_group", g))
                if user and group:
                    add(acts, group, user)
        elif t == "aws_iam_group_membership":
            group = names.get(("iam_group", v.get("group")))
            for u in _as_list(v.get("users")):
                user = names.get(("iam_user", u))
                if user and group:
                    add(acts, group, user)
        elif t == "aws_lambda_function":
            fn, role = by_arn.get(str(v.get("arn"))), by_arn.get(str(v.get("role")))
            if fn and role:
                add(acts, role, fn)
        elif t == "aws_lambda_permission":
            fn = next((cid for arn, cid in by_arn.items()
                       if ctype.get(cid) == "function" and arn.endswith(":function:" + str(v.get("function_name")))), None)
            if fn:
                src = str(v.get("source_arn") or "")
                holder = next((cid for arn, cid in by_arn.items() if src and _iam_match(src, arn)), UNRESOLVED_HOLDER)
                api = re.match(r"^arn:aws[a-z-]*:execute-api:[^:]*:[^:]*:([^/]+)/", src)
                if holder is UNRESOLVED_HOLDER and api:
                    # An API Gateway invoke permission names the API by its id.
                    holder = next((cid for arn, cid in by_arn.items()
                                   if ctype.get(cid) == "api_gateway" and arn.endswith("/apis/" + api.group(1))),
                                  UNRESOLVED_HOLDER)
                add(access, fn, holder)
        if t in RESOURCE_POLICY_TYPES and v.get("policy"):
            key = v.get(RESOURCE_POLICY_TYPES[t])
            target = by_arn.get(f"arn:aws:s3:::{key}") if t == "aws_s3_bucket_policy" else by_arn.get(str(key))
            if not target:
                continue
            for actions, _r, principals, sources in _read(v["policy"], _ANYONE):
                if not _acting(actions):
                    continue
                for kind, value in principals:
                    h = principal_of(kind, value)
                    if h == "service":
                        # A service acting for a named component holds through it; a
                        # service with no source condition is the provider, not a holder.
                        for s in sources:
                            for arn, cid in by_arn.items():
                                if _iam_match(s, arn):
                                    add(access, target, cid)
                    elif h != root:
                        add(access, target, h)

    for principal, stmts in grants.items():
        for actions, res, _p, _s in stmts:
            for arn, target in by_arn.items():
                if target == principal or not _acts_on(_acting(actions), arn) \
                        or not any(_resource_matches(p, arn) for p in res):
                    continue
                add(access, target, principal)
                if ctype.get(target) in ACT_AS_ACTIONS and _covers(actions, ACT_AS_ACTIONS[ctype[target]]):
                    add(acts, target, principal)

    def actors(cid, seen):
        """Everyone who can act as `cid`, transitively; UNRESOLVED_HOLDER if anyone can't be named."""
        out = set()
        for a in acts.get(cid, ()):
            if a is UNRESOLVED_HOLDER:
                return None
            if a in seen:
                continue
            seen.add(a)
            out.add(a)
            more = actors(a, seen)
            if more is None:
                return None
            out |= more
        return out

    unresolved = 0
    for c in components:
        cid = c["component_id"]
        if cid not in by_arn.values() or c["type"] == "account":
            continue
        direct = set(access.get(cid, ())) | (set(acts.get(cid, ())) if c["type"] in IDENTITY_TYPES else set())
        held = set()
        ok = UNRESOLVED_HOLDER not in direct
        for h in direct - {UNRESOLVED_HOLDER}:
            held.add(h)
            more = actors(h, {h, cid})
            if more is None:
                ok = False
                break
            held |= more
        if not ok:
            c["attributes"].pop("held_by", None)
            c["attributes"]["held_by_unresolved"] = "a holder cannot be named (a principal outside the inventory or anyone)"
            unresolved += 1
            continue
        if root:
            held.add(root)
        held.discard(cid)
        c["attributes"]["held_by"] = sorted(held)
    # An inline role policy has no ARN of its own: whoever holds its role holds
    # it, and so does the role.
    by_cid = {c["component_id"]: c for c in components}
    for c in components:
        role = names.get(("iam_role", c["attributes"].get("attached_to_role")))
        if c["type"] != "iam_policy" or c["component_id"] in by_arn.values() or not role:
            continue
        ra = by_cid[role]["attributes"]
        if "held_by" in ra:
            c["attributes"]["held_by"] = sorted(set(ra["held_by"]) | {role})
        else:
            c["attributes"]["held_by_unresolved"] = ra.get("held_by_unresolved", "its role's holders are unresolved")
            unresolved += 1
    if account:
        account["attributes"]["identities"] = sorted(
            [c["component_id"] for c in components if c["type"] in IDENTITY_TYPES] + [account["component_id"]])
    return unresolved


# The account's criticality and who judged it (REQ-PAI-3), declared here because
# the account has no resource tags. Criticality is to the system: the account can
# act on every component, so it is critical (ISSO, 2026-12-15).
ACCOUNT_CLASSIFICATION_AUTHORS = {"mission_criticality": "critical", "criticality_judged_by": "isso"}


def build_account_component(components):
    """The AWS account itself, as one component. Account-level findings (no
    Organization, Macie off, the root user signing in) have no other resource to
    land on. The account ID is read from the ARNs of the components already
    built, so the component exists only when the build saw this account; the
    published signal carries it redacted (scripts/_redact.py). None when no ARN
    names an account, or when the ARNs name more than one."""
    accounts = {m.group(1) for c in components
                for m in [ACCOUNT_IN_ARN.match(str(c.get("native_id") or ""))] if m}
    if len(accounts) != 1:
        return None
    account = accounts.pop()
    component = {
        "component_id": component_id_for_cloud("primary", "account"),
        "type": "account",
        "resource_type": CFN_TYPE_BY_NORMALIZED["account"],
        "native_id": f"arn:aws:iam::{account}:root",
        # How Security Hub names the account in its findings.
        "attributes": {"aliases": [f"AWS::::Account:{account}"]},
    }
    apply_mas_defaults(component)
    apply_iiw_defaults(component)
    apply_classification_defaults(component)
    component["attributes"]["classification"].update(ACCOUNT_CLASSIFICATION_AUTHORS)
    return component


def apply_static_bundles(components, bundle_dir, doc):
    """Record each app's static bundle (data/apps.json `static`) on the website
    bucket's component: the site path it is served under and the SHA-256 of the
    bundle the deploy publishes there. Code served to visitors stays in the
    inventory once it is no longer inside a Lambda package. A bundle absent from
    this run is recorded with no hash and the reason, never left out."""
    bucket = next((c for c in components if c.get("component_id") == "aws::object_store::website"), None)
    if bucket is None:
        return
    out = []
    for app, bundle, path in _apps.statics(doc):
        f = Path(bundle_dir) / bundle
        entry = {"app": app, "path": f"/{path}/", "bundle": bundle}
        if f.is_file():
            entry["sha256"] = sha256_file(f)
        else:
            entry["sha256"] = None
            entry["absent_reason"] = "the bundle was not built in this run"
        out.append(entry)
    if out:
        bucket.setdefault("attributes", {})["app_static_bundles"] = out


def load_bootstrap_state(bootstrap_dir="bootstrap"):
    """The bootstrap stack's state: the BOOTSTRAP_STATE_JSON snapshot when one is
    named, else `terraform show -json`. None when neither is available."""
    snapshot = os.environ.get("BOOTSTRAP_STATE_JSON")
    if snapshot:
        # A named snapshot is CI's one read of the trust root. If it is missing,
        # empty or unparseable, publishing would drop the highest-privilege
        # identities from the inventory without anyone noticing, so stop.
        try:
            state = json.loads(Path(snapshot).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"error: bootstrap state snapshot {snapshot} unreadable: {exc}") from exc
        if not state:
            raise SystemExit(f"error: bootstrap state snapshot {snapshot} is empty")
        return state
    return run_terraform([f"-chdir={bootstrap_dir}", "show", "-json"])


def build_bootstrap_components(existing=(), bootstrap_dir="bootstrap", state=False):
    """Inventory the CI/CD identity plane defined in infrastructure/bootstrap.

    The bootstrap module (GitHub OIDC provider, deploy + assessment roles, the
    operators IAM group, and their policies) lives in a SEPARATE Terraform state
    from the application module. These are the highest-privilege identities
    governing the production system, so they belong in the canonical inventory.

    Best-effort when no snapshot is named: reads the bootstrap state via `terraform -chdir=<dir> show
    -json` and reuses the same normalization as the application module. No-ops
    (returns []) when the bootstrap state is not available locally — the same
    bootstrap-before-state-backend chicken-and-egg the SBOM loaders tolerate —
    so a developer run without bootstrap access still produces a valid signal,
    while CI (which has the state) inventories them.

    When BOOTSTRAP_STATE_JSON names a file, that snapshot is used instead, and
    terraform is not run: CI reads the bootstrap state once and hands the same
    snapshot to the boundary map, so the two cannot describe different moments.
    A named file that is missing, empty or unparseable stops the build: the
    trust root would otherwise drop out of the inventory silently."""
    if state is False:
        state = load_bootstrap_state(bootstrap_dir)
    if not state:
        print(f"info: no bootstrap state at {bootstrap_dir}/; CI/CD identity-plane "
              f"components not added this run", file=sys.stderr)
        return []
    comps = build_cloud_components(state, {}, module_dir="infrastructure/bootstrap")
    # A resource both stacks know about (the CloudFront distribution: managed
    # here, read by the application module as a data source) must appear once,
    # or the inventory gate's native_id-uniqueness check fails. Keep the entry
    # already built and record which stack manages it.
    by_native = {c.get("native_id"): c for c in existing if c.get("native_id")}
    by_cid = {c.get("component_id"): c for c in existing}
    fresh = []
    for c in comps:
        seen = by_native.get(c.get("native_id")) or by_cid.get(c.get("component_id"))
        if seen is not None:
            attrs = seen.setdefault("attributes", {})
            attrs["managed_by"] = "bootstrap"
            # The managing stack holds settings a data source does not export
            # (the distribution's TLS policy); carry over what the entry lacks.
            for key in CRYPTO_ATTRIBUTES:
                if key in c.get("attributes", {}) and key not in attrs:
                    attrs[key] = c["attributes"][key]
            continue
        c.setdefault("attributes", {})["tf_module"] = "bootstrap"
        fresh.append(c)
    print(f"info: inventoried {len(fresh)} bootstrap (CI/CD identity plane) components "
          f"({len(comps) - len(fresh)} already present from the application module)",
          file=sys.stderr)
    return fresh


# The cryptographic facts the Bill of Materials reads (build_cloud_components
# sets them from Terraform state).
CRYPTO_ATTRIBUTES = ("key_spec", "key_usage", "key_rotation", "tls_min_version")


# System name prefix: in-boundary AWS resources are named with it. Keep in sync
# with SYSTEM_PREFIX in scripts/reconcile.py (the gate enumerates the same set).
SYSTEM_PREFIX = "samaydlette"


def build_live_log_groups(existing_components, region="us-east-2"):
    """Source in-boundary CloudWatch log groups from LIVE account state and emit
    any not already represented from Terraform.

    Lambda execution log groups are auto-created by the service, so they are not
    in Terraform state and the state walk misses them (e.g. the compliance
    Lambda's group). Deriving them from live state is what makes the inventory
    actually complete — and what the reconciliation gate's live deny-by-default
    check (invariant a) requires. No-ops gracefully when the AWS CLI is
    unavailable (local builds); CI runs with the deploy role's logs:Describe*.
    """
    try:
        out = subprocess.run(
            ["aws", "logs", "describe-log-groups", "--region", region, "--output", "json"],
            capture_output=True, text=True,
        )
        if out.returncode != 0:
            print(f"warning: live log-group enumeration skipped: {out.stderr.strip()}", file=sys.stderr)
            return []
        groups = (json.loads(out.stdout or "{}")).get("logGroups", [])
    except (OSError, json.JSONDecodeError) as exc:
        print(f"warning: live log-group enumeration skipped: {exc}", file=sys.stderr)
        return []

    have = {(c.get("native_id") or "").rstrip(":*") for c in existing_components}
    new = []
    for lg in groups:
        name = lg.get("logGroupName", "")
        if SYSTEM_PREFIX not in name.lower():
            continue
        native_id = (lg.get("arn") or "").rstrip(":*")
        if not native_id or native_id in have:
            continue
        short = name.rsplit("/", 1)[-1]
        if short.startswith(f"{SYSTEM_PREFIX}-com-"):
            short = short[len(f"{SYSTEM_PREFIX}-com-"):]
        cid = component_id_for_cloud(short.replace("-", "_"), "log_group")
        component = {
            "component_id": cid,
            "type": "log_group",
            "resource_type": CFN_TYPE_BY_NORMALIZED["log_group"],
            "native_id": native_id,
            "attributes": {
                "log_group_name": name,
                "retention_in_days": lg.get("retentionInDays"),
                "kms_key_id": lg.get("kmsKeyId"),
                "source": "live-describe",
            },
        }
        apply_mas_defaults(component)
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        new.append(component)
        have.add(native_id)
    return new


def build_npm_components(lock_path, function=None, lifecycle="runtime",
                         existing_components=None):
    """Read package-lock.json (lockfileVersion 3) and emit npm components.

    lifecycle distinguishes what a package is doing here. "runtime" means it
    ships and executes in the deployed system. "build-time" means it runs only
    in CI and is never deployed — build tooling whose output the pipeline
    nonetheless trusts, which is why it is inventoried rather than ignored.

    function overrides the per-type IIW default, which is written for the
    compliance Lambda and is false for anything else; passing the wrong one
    silently mislabels every component from that tree.

    existing_components dedupes by PURL across sources, because the same
    package@version can appear in more than one lockfile and the inventory holds
    one component per PURL. Earlier callers win, so a package that is both
    shipped and used at build time keeps its runtime classification.
    """
    if not lock_path.exists():
        return []
    try:
        lock = json.loads(lock_path.read_text())
    except json.JSONDecodeError:
        print(f"warning: could not parse {lock_path}", file=sys.stderr)
        return []
    components = []
    seen = {c.get("global_id", {}).get("purl")
            for c in (existing_components or [])} - {None}
    for path, info in (lock.get("packages") or {}).items():
        if path == "":
            # The root package is the Lambda itself, not a dependency.
            continue
        # The package name is the FINAL node_modules segment. A nested dependency
        # lives at ".../node_modules/<scope>/<name>", so split on the LAST
        # "node_modules/" (rsplit), not the first — otherwise the parent path
        # leaks into the name and the PURL is malformed.
        name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
        version = info.get("version")
        if not name or not version:
            continue
        purl = npm_purl(name, version)
        if purl in seen:
            # The same package@version can be hoisted into several nesting paths;
            # the canonical inventory holds one component per unique PURL.
            continue
        seen.add(purl)
        component = {
            "component_id": component_id_for_npm(name, version),
            "type": "npm_package",
            "global_id": {"purl": purl},
            "attributes": {
                "name": name,
                "version": version,
                "lockfile_path": path,
                "integrity": info.get("integrity"),
            },
        }
        apply_mas_defaults(component)
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        component["attributes"]["lifecycle"] = lifecycle
        if function:
            component["attributes"]["function"] = function
        components.append(component)
    return components


def build_sbom_components(sbom_path, existing_components=None,
                          dependency_of="application", diagram_label=None):
    """Read a CycloneDX JSON SBOM and emit software components for the inventory.

    Used to ingest each app's dependency trees (data/apps.json), which
    scripts/scan-sca.sh writes as CycloneDX into the same working directory
    this script runs from. The manifest says how each tree's packages are
    described: `dependency_of` (what they are a dependency of) and
    `diagram_label`. Using the already-resolved SBOM as
    the source of truth means we don't re-resolve dependency trees here.

    Graceful like the other loaders: returns [] when the path is missing, empty,
    or not valid JSON, so this is a no-op when an app wasn't built.

    Type choice: each component is typed by its PURL ecosystem -- 'pkg:pypi/...'
    becomes 'pypi_package', 'pkg:npm/...' becomes 'npm_package' -- and the IIW
    asset-type and function attributes are derived from the ecosystem and the
    source SBOM, so a PyPI dependency is not mislabeled as an npm package and an
    SPA dependency is not mislabeled as a Lambda runtime dependency. The ecosystem
    is also preserved in attributes.ecosystem and the PURL.

    De-duplicates by PURL against components already in `existing_components`
    (so the compliance Lambda's npm packages aren't double-counted on overlap)
    and against earlier entries in this same SBOM.
    """
    if not sbom_path.exists():
        return []
    raw = sbom_path.read_text()
    if not raw.strip():
        return []
    try:
        sbom = json.loads(raw)
    except json.JSONDecodeError:
        print(f"warning: could not parse {sbom_path}", file=sys.stderr)
        return []

    seen_purls = set()
    for c in (existing_components or []):
        purl = (c.get("global_id") or {}).get("purl")
        if purl:
            seen_purls.add(purl)

    components = []
    for entry in (sbom.get("components") or []):
        purl = entry.get("purl")
        if not purl:
            # CycloneDX entries without a PURL aren't addressable software
            # packages (e.g. file/operating-system components); skip them.
            continue
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        name = entry.get("name")
        version = entry.get("version")
        ecosystem = purl_ecosystem(purl) or "unknown"
        # Type by the PURL's actual ecosystem, and derive role-aware IIW facts so
        # the FedRAMP IIW (Appendix M) reports each package's real ecosystem and
        # role: an app's npm dependency, an app's PyPI dependency, and the
        # compliance-Lambda npm dependency must not read identically. These are
        # set before apply_iiw_defaults, which only fills missing keys.
        if ecosystem == "pypi":
            ptype, eco_label = "pypi_package", "PyPI"
        elif ecosystem == "npm":
            ptype, eco_label = "npm_package", "npm"
        else:
            ptype, eco_label = "npm_package", ecosystem
        asset_type = f"Software Package ({eco_label})"
        role = f"Dependency of the {dependency_of} ({eco_label})"
        component = {
            "component_id": component_id_for_sbom(ecosystem, name, version),
            "type": ptype,
            "global_id": {"purl": purl},
            "attributes": {
                "name": name,
                "version": version,
                "ecosystem": ecosystem,
                "sbom_source": sbom_path.name,
                "iiw_asset_type": asset_type,
                "function": role,
                "diagram_label": diagram_label or f"Open-source dependency of the {dependency_of}",
            },
        }
        apply_mas_defaults(component)
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        components.append(component)
    return components


THIRD_PARTY_PATH = Path(__file__).resolve().parent.parent / "data" / "third-party-components.json"
NOT_RECORDED = "not recorded"
TPR_FIELDS = ("upstream_offering", "upstream_component_id", "responsibility_split")


def load_third_party_records(path, known_ids):
    """REQ-TPR-1 records for external services: {component_id: record}. Fails
    closed on a malformed file or a record for a service the inventory does not
    declare (a stale record would otherwise go unnoticed)."""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"::error::third-party record {path} is unreadable ({type(exc).__name__})") from None
    recs = doc.get("components") if isinstance(doc, dict) else None
    if not isinstance(recs, dict):
        raise SystemExit(f"::error::third-party record {path} has no components object")
    for cid, rec in recs.items():
        if cid not in known_ids:
            raise SystemExit(f"::error::third-party record names {cid}, which is not an inventoried external service")
        if not isinstance(rec, dict):
            raise SystemExit(f"::error::third-party record for {cid} is not an object")
        split = rec.get("responsibility_split")
        if split is not None and not (isinstance(split, dict) and split.get("upstream_runs") and split.get("provider_configures")):
            raise SystemExit(f"::error::third-party record for {cid}: responsibility_split needs upstream_runs and provider_configures")
    return recs


def third_party_attributes(rec):
    """The TPR-1 fields for one component. A record without a decision
    (decided_by and decided_on) publishes every field as "not recorded"."""
    if rec is None:
        return {**{f: NOT_RECORDED for f in TPR_FIELDS}, "third_party_record": {"status": "no record"}}
    if not (rec.get("decided_by") and rec.get("decided_on")):
        return {**{f: NOT_RECORDED for f in TPR_FIELDS},
                "third_party_record": {"status": "drafted; no decision recorded"}}
    out = {f: rec.get(f) or NOT_RECORDED for f in TPR_FIELDS}
    out["third_party_record"] = {"status": "decided", "decided_by": rec["decided_by"],
                                 "decided_on": rec["decided_on"]}
    return out


def build_external_components(third_party_path=THIRD_PARTY_PATH):
    """Emit synthetic components for external services in boundary per ROT #2.

    These services aren't in Terraform state (they're upstream public services
    or operator-account scaffolding); they're declared here so the canonical
    inventory matches the Authorization Boundary Diagram. Identifiers are the
    public service URLs where applicable; Duo has none (it is the free
    authenticator app, with no Duo tenant).
    """
    services = [
        {
            "id": "ext::sigstore-fulcio",
            "native_id": "https://fulcio.sigstore.dev",
            "name": "Sigstore Fulcio",
            "purpose": "Issues short-lived X.509 signing certificates per CI run",
            "cia_impact": "signing-chain integrity",
            "verification": "OIDC token bound to GitHub Actions workflow identity",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::sigstore-rekor",
            "native_id": "https://rekor.sigstore.dev",
            "name": "Sigstore Rekor",
            "purpose": "Append-only public transparency log of every signature",
            "cia_impact": "signing-chain integrity",
            "verification": "Inclusion proof checked by cosign verify-blob",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::github-oidc",
            "native_id": "https://token.actions.githubusercontent.com",
            "name": "GitHub Actions OIDC token issuer",
            "purpose": "Issues per-workflow-run identity tokens consumed by Fulcio and AWS",
            "cia_impact": "identity / authentication",
            "verification": "JWT signature verification against the issuer's public JWKS",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::github-repo",
            "native_id": "https://github.com/sam-aydlette/samaydlette.com",
            "name": "GitHub repository + Actions",
            "purpose": "Source of record; CI/CD orchestrator",
            "cia_impact": "deploy-chain integrity",
            "verification": "Branch protection on main, OPA gate, SCN tag validator, secret scanning with push protection",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::duo-mfa",
            "native_id": "duo:operator-mfa",
            "name": "Duo (operator MFA)",
            "purpose": "Authenticator app (TOTP) for the GitHub account's multi-factor authentication",
            "cia_impact": "privileged-account authentication",
            "verification": "Operator-side configuration on the operator's phone; the free app has no tenant or admin API to read.",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::github-advisory-db",
            "native_id": "https://github.com/advisories",
            "name": "GitHub Advisory Database",
            "purpose": "Upstream vulnerability data for Dependabot",
            "cia_impact": "VDR ingest accuracy",
            "verification": "Public service; corroborated against CISA KEV",
            "fedramp_status": "external; no separate FedRAMP authorization",
        },
        {
            "id": "ext::cisa-kev",
            "native_id": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "name": "CISA Known Exploited Vulnerabilities catalog",
            "purpose": "Authoritative list of CVEs known to be actively exploited",
            "cia_impact": "VDR ingest accuracy",
            "verification": "U.S. federal government source",
            "fedramp_status": "external; U.S. federal government source",
        },
    ]
    tpr = load_third_party_records(third_party_path, {s["id"] for s in services})
    components = []
    for svc in services:
        component = {
            "component_id": svc["id"],
            "type": "external_service",
            "native_id": svc["native_id"],
            "attributes": {
                "name": svc["name"],
                "purpose": svc["purpose"],
                "cia_impact": svc["cia_impact"],
                "verification_mechanism": svc["verification"],
                "fedramp_status": svc["fedramp_status"],
                # REQ-TPR-1: upstream offering, upstream component ID, and the split.
                **third_party_attributes(tpr.get(svc["id"])),
            },
        }
        apply_mas_defaults(component)
        if "information_flow" in svc:
            component["information_flow"] = [dict(f) for f in svc["information_flow"]]
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        components.append(component)
    return components


def build_html_components(website_root):
    """Hash every HTML file under the website/ tree as an html_artifact."""
    if not website_root.is_dir():
        return []
    components = []
    for html_path in sorted(website_root.rglob("*.html")):
        rel = html_path.relative_to(website_root).as_posix()
        digest = sha256_file(html_path)
        component = {
            "component_id": component_id_for_html(rel),
            "type": "html_artifact",
            "global_id": {"sha256": digest},
            "attributes": {
                "path": rel,
                "size_bytes": html_path.stat().st_size,
            },
        }
        apply_mas_defaults(component)
        apply_iiw_defaults(component)
        apply_classification_defaults(component)
        components.append(component)
    return components


# =============================================================================
# VALIDATION JOINER
# =============================================================================


def build_validations(validations_doc, components):
    """Convert OPA results into schema-conformant validations[].

    Each result names the components it evaluated via component_refs. That join
    field is the entire point of the article-27 proposal: the validation result
    is no longer a per-system black box but composes across CSPs because every
    consumer can match on component_refs.
    """
    component_ids = {c["component_id"] for c in components}
    by_html_path = {
        c["attributes"]["path"]: c["component_id"]
        for c in components
        if c["type"] == "html_artifact"
    }
    by_cloud_name = {}
    for c in components:
        if c["type"] in {"object_store", "cdn_distribution", "function"}:
            tf_name = c.get("attributes", {}).get("tf_name")
            if tf_name:
                by_cloud_name[(c["type"], tf_name)] = c["component_id"]

    validations = []
    skipped = 0
    for idx, result in enumerate(validations_doc.get("results") or []):
        kind = result.get("kind")
        compliant = result.get("compliant")
        violations = result.get("violations") or []
        policy_version = result.get("policy_version") or "unknown"
        refs = []

        if kind == "infrastructure":
            tf_type = result.get("resource_type")
            tf_name = result.get("resource_name")
            normalized = TYPE_BY_TF_TYPE.get(tf_type)
            if normalized:
                cid = by_cloud_name.get((normalized, tf_name))
                if cid:
                    refs = [cid]
            # Resources outside the schema's component vocabulary (IAM, log
            # groups, attribute-only resources) are intentionally skipped.
            if not refs:
                skipped += 1
                continue
        elif kind == "accessibility":
            file_path = result.get("file_path") or ""
            # file_path is relative to the directory terraform-plan.sh ran in
            # (infrastructure/), pointing at ../website/<rel>. Normalize.
            normalized_path = file_path.split("website/", 1)[-1] if "website/" in file_path else file_path
            cid = by_html_path.get(normalized_path)
            if cid:
                refs = [cid]
            if not refs:
                skipped += 1
                continue
        else:
            skipped += 1
            continue

        # Sanity: refs must exist in this signal's components.
        refs = [r for r in refs if r in component_ids]
        if not refs:
            skipped += 1
            continue

        # result is derived from violations, not from the OPA `compliant` flag
        # alone: a "pass" with a non-empty violations[] is internally
        # contradictory (the schema documents violations as findings "when
        # result is 'fail'"). If the policy reported any violation for the
        # referenced components, the validation fails regardless of how
        # `compliant` was computed upstream. This makes the signal fail-safe
        # against an OPA/terraform-plan.sh mismatch rather than masking it.
        result = "pass" if (compliant and not violations) else "fail"
        validations.append({
            "validation_id": f"v-{idx:04d}",
            "policy": {
                "id": "terraform.compliance",
                "version": policy_version,
            },
            "result": result,
            "component_refs": refs,
            "violations": violations,
        })

    if skipped:
        print(f"info: skipped {skipped} OPA results that did not map to schema component types", file=sys.stderr)
    return validations


# KSI family (the middle token of KSI-XXX-YYY) → the inventory component types
# in that family's domain. It fills only evidence.component_refs; it never
# decides a status. `None` means the whole inventory (policy & inventory KSIs);
# the empty set means no component evidence (documentation-only families such
# as cybersecurity education).
KSI_FAMILY_EVIDENCE_TYPES = {
    "CED": set(),  # education/training — evidenced by docs, not components
    "CMT": {"function", "object_store", "cdn_distribution"},
    "CNA": {"object_store", "cdn_distribution", "function", "api_gateway",
            "dns_zone", "tls_certificate", "secrets_manager", "identity_provider", "kms_key"},
    "IAM": {"iam_role", "iam_policy", "iam_group", "iam_user", "oidc_provider", "identity_provider", "secrets_manager"},
    "INR": {"log_group", "function", "notification_topic", "metric_alarm"},
    "MLA": {"log_group", "function", "cdn_distribution", "notification_topic", "metric_alarm", "message_queue"},
    "PIY": None,  # policy & inventory — whole inventory is the evidence
    "RPL": {"object_store"},
    "SCR": {"npm_package", "pypi_package", "external_service"},
    "SVC": {"object_store", "cdn_distribution", "function", "kms_key",
            "tls_certificate", "api_gateway", "secrets_manager", "event_schedule"},
}


def _types_match(rule, tf_type):
    """policies/compliance/ksi.rego types_match: `*` matches any type."""
    types = rule.get("resource_types") or []
    return "*" in types or tf_type in types


def build_ksi_statuses(catalog, components, validations, rules=None):
    """Emit a per-KSI block for every in-scope (Moderate) indicator in the
    catalog: this deploy's gate result for the KSI, not its compliance status.
    The compliance status is the SDR's keySecurityIndicators.

    A KSI's checks are the OPA rules whose custom.ksi_ids name it, attributed
    as policies/compliance/ksi.rego attributes them at the plan stage: a rule
    (not runtime_only) covers a validation when the validation evaluated a
    resource of a type in the rule's custom.resource_types (`*` any), and
    fails there when it reported a violation on that resource. Status:
    `fail` if an attributed check failed, `pass` if attributed checks ran and
    none failed, `not-evaluated` if no attributed check ran.

    `rules` is the output of _ksi_methods.rule_annotations (read with `opa
    inspect`); tests inject it. With no validations there is nothing to
    attribute, so the rules are not read."""
    if rules is None:
        rules = _ksi_methods.rule_annotations() if validations else []
    plan_rules = [r for r in rules if not r.get("runtime_only")]
    # One validation at a time, so each observation keeps its validation_id.
    observed = [(v["validation_id"],
                 _ksi_methods.gate_observations({"components": components, "validations": [v]}, "plan"))
                for v in validations]

    by_type = {}
    for c in components:
        by_type.setdefault(c.get("type"), []).append(c.get("component_id"))
    all_ids = [c.get("component_id") for c in components]

    ksis = []
    for family_code, family in sorted((catalog.get("KSI") or {}).items()):
        evidence_types = KSI_FAMILY_EVIDENCE_TYPES.get(family_code, None)
        for ind in family.get("indicators", []) or []:
            if not (ind.get("impact") or {}).get("moderate"):
                continue  # out of scope for a Moderate system
            if evidence_types is None:
                comp_refs = list(all_ids)
            else:
                comp_refs = [cid for t in evidence_types for cid in by_type.get(t, [])]
            ksi_rules = [r for r in plan_rules if ind["id"] in (r.get("ksi_ids") or [])]
            attributed, failed = [], []
            for vid, obs in observed:
                hits = [(r, o) for r in ksi_rules for o in obs if _types_match(r, o["tf_type"])]
                if not hits:
                    continue
                attributed.append(vid)
                if any(r["id"] in o["violation_ids"] for r, o in hits):
                    failed.append(vid)
            if attributed:
                method = "policy-validation"
                status = "fail" if failed else "pass"
            else:
                status = "not-evaluated"
                # in inventory, or doc/training-based; no attributed check ran
                method = "inventory-attestation" if comp_refs else "documentation"
            ksis.append({
                "id": ind["id"],
                "name": ind.get("name"),
                "family": family_code,
                "status": status,
                "impact": "moderate",
                "method": method,
                "controls": [c.get("control_id") for c in ind.get("controls", []) or []],
                "evidence": {
                    "validation_ids": attributed,
                    "failed_validation_ids": failed,
                    "component_refs": comp_refs,
                },
            })
    return ksis


# =============================================================================
# PROVENANCE
# =============================================================================


def build_provenance():
    """Read GITHUB_* env vars when running in Actions; fall back to local."""
    repo = os.environ.get("GITHUB_REPOSITORY")
    # GITHUB_WORKFLOW_REF is the fully-qualified workflow reference
    # (OWNER/REPO/.github/workflows/FILE@REF) and is exactly the Fulcio
    # certificate SAN. GITHUB_WORKFLOW (the display name, with spaces) is NOT a
    # valid SAN, so builder.id must be built from WORKFLOW_REF.
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF")
    run_id = os.environ.get("GITHUB_RUN_ID")
    sha = os.environ.get("GITHUB_SHA")
    ref = os.environ.get("GITHUB_REF")

    if repo and workflow_ref and sha:
        builder_id = f"https://github.com/{workflow_ref}"
        provenance = {
            "builder": {
                "id": builder_id,
                "run_id": run_id or "unknown",
                "version": "github-actions",
            },
            "source": {
                "repository": f"https://github.com/{repo}",
                "commit": sha,
                "ref": ref or "unknown",
            },
        }
        # When the CI deploy is going to sign this signal, pre-populate the
        # attestation reference *before* signing so the cosign signature
        # covers it. The bundle itself is published as a sidecar at this URL.
        # KSI_SIGN=1 is set by the CI step that runs cosign sign-blob; absent
        # locally so unsigned signals don't claim a bundle they don't have.
        if os.environ.get("KSI_SIGN") == "1":
            provenance["attestation"] = {
                "format": "sigstore-bundle",
                "url": "https://samaydlette.com/.well-known/ksi-signal.bundle",
                "verification": {
                    "tool": "cosign",
                    # Exact identity pin (no workflow wildcard): the bundle must be
                    # signed by THIS workflow at THIS ref, equal to builder.id. A
                    # `.+` here would accept a signature from any workflow in the repo.
                    "certificate_identity": builder_id,
                    "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
                },
            }
        return provenance

    # Local fallback. Try git for the commit; the rest is best-effort.
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit = "0000000"
    return {
        "builder": {
            "id": "local",
            "run_id": "local",
            "version": "local",
        },
        "source": {
            "repository": "https://github.com/sam-aydlette/samaydlette.com",
            "commit": commit,
            "ref": "local",
        },
    }


# =============================================================================
# MAIN
# =============================================================================


def main():
    cwd = Path.cwd()
    repo_root = cwd.parent
    website_root = repo_root / "website"
    lambda_lock = cwd / "lambda" / "package-lock.json"
    a11y_lock = repo_root / "tools" / "a11y" / "package-lock.json"
    # CycloneDX SBOMs that scripts/scan-sca.sh writes (in this same
    # infrastructure/ directory) for each app tree in data/apps.json. One that is
    # absent because its app wasn't built is skipped by build_sbom_components.
    app_sboms = [cwd / name for name in _apps.app_sboms(_apps.load())]
    app_sbom_text = _apps.app_sbom_text(_apps.load())
    validations_path = cwd / "validations.json"
    schema_id = "https://samaydlette.com/.well-known/ksi-signal.schema.json"
    output_path = cwd / "ksi-signal.json"

    # Single source of truth for system categorization (assessment F-2 /
    # Decision 1). Every generator reads impact_level from here; the
    # reconciliation gate fails closed if the artifacts ever disagree.
    system_profile = json.loads((repo_root / "data" / "system-profile.json").read_text())

    tf_outputs = run_terraform(["output", "-json"]) or {}
    tf_state = run_terraform(["show", "-json"]) or {}

    components = []
    components.extend(build_cloud_components(tf_state, tf_outputs))
    # CI/CD identity plane (bootstrap module, separate Terraform state): the
    # GitHub OIDC provider, deploy/assessment roles, and operators group. These
    # govern the production system and are inventoried, not excused (their
    # weaknesses are tracked as POAM-026/027). Best-effort: no-ops if the
    # bootstrap state isn't reachable from this run (CI has it).
    boot_state = load_bootstrap_state()
    components.extend(build_bootstrap_components(components, state=boot_state))
    account = build_account_component(components)
    if account:
        components.append(account)
    # Supplement the Terraform-state walk with live-only in-boundary resources
    # (Lambda auto-creates execution log groups outside Terraform state). The
    # reconciliation gate's live completeness check enforces nothing else is
    # missed.
    components.extend(build_live_log_groups(components))
    # Who holds access to each component, from both stacks' IAM policies. Without
    # the bootstrap state the identity plane is missing, so nothing is recorded and
    # every holder reads as unresolved.
    if boot_state:
        left = apply_holders(components, [tf_state, boot_state])
        print(f"info: holders recorded; {left} component(s) left unresolved", file=sys.stderr)
    components.extend(build_npm_components(lambda_lock))
    # The accessibility scanner is build tooling: it never deploys and holds no
    # data. It is inventoried anyway because it is not inert. Its own manifest
    # calls it a "fact-producer for the OPA gate" — pa11y emits the facts that
    # infrastructure/policy/accessibility.rego makes a pass/fail decision on, so
    # a compromised dependency there could make a failing site pass a compliance
    # gate. That is an integrity path into a control decision, and a supply
    # chain that can influence a gate belongs in the inventory that the gate is
    # reconciled against. Marked build-time so it never reads as deployed.
    components.extend(build_npm_components(
        a11y_lock,
        function="Build-time dependency of the accessibility fact-producer (npm)",
        lifecycle="build-time",
        existing_components=components))
    # Ingest each app's resolved dependency trees from the Syft CycloneDX SBOMs
    # named in data/apps.json, so the
    # canonical inventory covers more than the compliance Lambda's npm packages.
    # The manifest says how each tree's packages are described. Each call
    # dedupes by PURL against components already collected.
    for sbom in app_sboms:
        components.extend(build_sbom_components(sbom, components, **app_sbom_text[sbom.name]))
    components.extend(build_html_components(website_root))
    apply_static_bundles(components, cwd, _apps.load())
    components.extend(build_external_components())

    # Final safety net: dedupe by PURL across the whole list so no software
    # component is double-counted regardless of which loader produced it.
    deduped = []
    seen_purls = set()
    for c in components:
        purl = (c.get("global_id") or {}).get("purl")
        if purl is not None:
            if purl in seen_purls:
                continue
            seen_purls.add(purl)
        deduped.append(c)
    components = deduped

    if validations_path.exists():
        validations_doc = json.loads(validations_path.read_text())
    else:
        print(f"warning: {validations_path} not found; emitting empty validations[]", file=sys.stderr)
        validations_doc = {"results": []}

    validations = build_validations(validations_doc, components)

    # Per-KSI block: maps every in-scope FedRAMP 20x KSI to this deploy's gate
    # result (pass / fail / not-evaluated) with the validations + components
    # behind it, so the SDR's named KSIs are traceable to results in this signal.
    catalog_path = repo_root / "infrastructure" / "schemas" / "ksi-catalog.json"
    ksis = []
    if catalog_path.exists():
        catalog = json.loads(catalog_path.read_text())
        ksis = build_ksi_statuses(catalog, components, validations)
    else:
        print(f"warning: {catalog_path} not found; emitting empty ksis[]", file=sys.stderr)

    signal = {
        "$schema": schema_id,
        "signal_version": SIGNAL_VERSION,
        "signal_id": str(uuid.uuid4()),
        "fedramp_id": fedramp_id(),  # CDS-CSO-FID
        "emitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "emitter": "deploy",
        "csp": CSP,
        "system_id": SYSTEM_ID,
        "categorization": {
            "impact_level": system_profile["impact_level"],
            "fedramp_class": system_profile["fedramp_class"],
            "impact_level_canonical": system_profile["impact_level_canonical"],
            # Who approved the categorization; an unrecorded date is published as null (a gap).
            "categorization_approved_by": system_profile["categorization_approved_by"],
            "categorization_approved_on": system_profile["categorization_approved_on"],
            "fips_199": system_profile["fips_199"],
        },
        "provenance": build_provenance(),
        "components": components,
        "validations": validations,
        "ksis": ksis,
        "ownership": {
            "system_owner": "Sam Aydlette",
            "application_owner": "Sam Aydlette",
            "operator_contact": "https://www.linkedin.com/in/sa2/",
        },
        "disclosure": {
            "authorization_status": "self-attested-proof-of-concept",
            "fedramp_certified": False,
            "remarks": (
                "This system is not FedRAMP-certified. The artifacts published "
                "at /.well-known/ are self-attested by the operator and "
                "demonstrate an architectural pattern aligned with FedRAMP "
                "NTC-0009 (machine-readable authorization data, text-based "
                "equivalents, the five Balance Improvement Releases folding "
                "into default requirements). See "
                "https://samaydlette.com/trust/index.html for "
                "context and limitations."
            ),
            "related_artifacts": {
                "security_decision_record": "https://samaydlette.com/.well-known/security-decision-record.json",
                "vdr_report": "https://samaydlette.com/.well-known/vdr-report.json",
                "runtime_signal": "https://samaydlette.com/.well-known/ksi-signal-runtime.json",
                "boundary_diagram": "https://samaydlette.com/research/authorization-boundary.html",
            },
        },
    }

    # The account ID never leaves the build (scripts/_redact.py): every ARN and
    # configuration value is published with ACCOUNT in its place, and the
    # publication gate fails the deploy on any twelve-digit number that remains.
    signal = _redact.redact(signal)
    output_path.write_text(json.dumps(signal, indent=2) + "\n")
    print(
        f"Wrote {output_path} "
        f"({len(components)} components, {len(validations)} validations, {len(ksis)} KSIs)"
    )


if __name__ == "__main__":
    main()
