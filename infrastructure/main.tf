# =============================================================================
# TERRAFORM CONFIGURATION: Website Infrastructure with OPA Compliance
# =============================================================================
# This file sets up AWS infrastructure for a static website with security
# compliance monitoring.
#
# What this creates:
# - References existing S3 bucket and CloudFront distribution
# - Adds security settings to existing resources
# - Creates a Lambda function to monitor compliance
# - Sets up automated compliance checking
# =============================================================================

# =============================================================================
# SECURITY-SCAN SUPPRESSIONS
# =============================================================================
# Checkov suppressions live in .checkov.yaml at the repo root. Top-of-file
# inline annotations are not honored by Checkov; centralized configuration
# is the supported path.
#
# Each suppression is a decision record in data/system/decisions.json (former IDs
# POAM-003 through POAM-018) with full rationale.
# =============================================================================

# =============================================================================
# TERRAFORM REQUIREMENTS
# =============================================================================
# Specify which version of Terraform and which cloud providers to use
# =============================================================================
terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.58"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

# =============================================================================
# AWS CONNECTION SETUP
# =============================================================================
# Tell Terraform how to connect to AWS in different regions
# =============================================================================

# =============================================================================
# Resource-level classification tags (docs/policies/resource-tagging-standard.md)
# =============================================================================
# Every taggable resource carries the six governed classification axes. The two
# system-wide constant axes (AgencyScope, OwnerRole) are applied to every
# resource via provider default_tags; the four varying axes are applied
# per-resource from local.cls below, matching the inventory's derived
# classification so the reconciliation gate (PR-D Part 2) can assert live tags ==
# inventory. The build-time OPA completeness rule (policies.rego) fails the build
# if any taggable resource is missing a classification key, so a new resource
# cannot ship unclassified. AgencyScope is SIMULATED multi (no agency uses the
# offering; the demonstration rates findings as if several did). ExposureIntent is
# the method's Figure 6 intent. OwnerRole is a role label, never a personal identifier.
locals {
  classification_constant = {
    # SIMULATED: rated as if the offering served several agencies (operator,
    # 2026-12-15). No agency uses it.
    AgencyScope = "multi"
    OwnerRole   = "platform-operator"
    # Who classified the data and who judged the criticality: governed role labels
    # (operator, 2026-12-15: the ISSO). The vulnerability method publishes a
    # missing value as "not recorded".
    DataClassifiedBy    = "isso"
    CriticalityJudgedBy = "isso"
  }

  # Per-resource varying axes (data_sensitivity / mission_criticality /
  # internet_reachable / archetype). Keyed by a profile that mirrors a component's
  # derived classification in the canonical inventory.
  cls = {
    # KMS keys: low-confidentiality (public) control-plane key material.
    identity_secrets_public = { DataSensitivity = "public", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "identity-secrets", ExposureIntent = "internal" }
    # IAM roles, Secrets Manager: moderate-confidentiality (internal) credentials.
    identity_secrets_internal = { DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "identity-secrets", ExposureIntent = "internal" }
    # Log groups, the log bucket, the internal compliance Lambda.
    security_tooling = { DataSensitivity = "public", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "security-tooling", ExposureIntent = "internal" }
    # The compliance DLQ (not an inventory component; classified for completeness).
    security_tooling_internal = { DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "security-tooling", ExposureIntent = "internal" }
    # The Silk Reeling app Lambda: reachable through its API, and it handles
    # signed-in users' requests, so internal (moderate confidentiality).
    app_tier = { DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "true", Archetype = "app-tier", ExposureIntent = "public-backed", ExposureRationale = "Invoked only through the Silk Reeling API" }
    # The website bucket: public site content, reached only through CloudFront.
    site_content = { DataSensitivity = "public", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "internal-tooling", ExposureIntent = "public-backed", ExposureRationale = "Read only by CloudFront through origin access control" }
    # The public API Gateway (and its stage): internet-reachable, and it carries
    # signed-in users' requests to the app, so internal like the app Lambda.
    public_edge = { DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "true", Archetype = "public-edge", ExposureIntent = "public-edge", ExposureRationale = "The Silk Reeling API: internet requests land here" }
    # The daily EventBridge schedule.
    internal_tooling_low = { DataSensitivity = "public", MissionCriticality = "low", InternetReachable = "false", Archetype = "internal-tooling", ExposureIntent = "internal" }
    # The Cognito user pool: identity provider, reachable, holds credentials, and
    # each user's email address: PII (NIST SP 800-122), low impact. Its users are
    # the operator's test accounts standing in for agency users (ISSO, 2026-12-15).
    identity_provider = { DataSensitivity = "pii", MissionCriticality = "moderate", InternetReachable = "true", Archetype = "identity-secrets", ExposureIntent = "public-edge", ExposureRationale = "The hosted sign-in page: internet requests land here" }
  }
}

# Main AWS connection for most resources
provider "aws" {
  region = var.aws_region
  default_tags {
    tags = local.classification_constant
  }
}

# Special connection for SSL certificates (they must be in us-east-1 for CloudFront)
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
  default_tags {
    tags = local.classification_constant
  }
}

# =============================================================================
# FIND EXISTING AWS RESOURCES
# =============================================================================
# These sections locate my existing AWS resources that were created manually,
# so Terraform can work with them without breaking anything
# =============================================================================

# The S3 bucket that holds the website files. It was created by hand and only
# looked up here until 2026-11-23, when it was adopted (imports.tf) so its tags
# are set in code like every other resource's. It is not reachable on its own:
# CloudFront reads it through origin access control, so it backs a public
# component (ExposureIntent) without being one.
resource "aws_s3_bucket" "website" {
  # checkov:skip=CKV_AWS_144:Cross-region replication declined; risk-accepted, DEC-003.
  # checkov:skip=CKV2_AWS_62:No event-driven workflow consumes these objects; risk-accepted, DEC-004.
  # checkov:skip=CKV_AWS_145:SSE-S3 (AES256) for public site content; a customer CMK adds no confidentiality (DEC-029, by check ID).
  bucket = var.domain_name

  tags = merge(local.cls.site_content, {
    Name               = var.domain_name
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Public"
    Owner              = var.owner
    AutomationExempt   = "false"
    ComplianceScope    = "Section508"
    # ReceivesFrom declares each information flow into a component, as
    # "<sender ARN>:<data classes it carries>" (classes joined with +, never
    # above the receiver's DataSensitivity). CloudFront reads the site's pages.
    ReceivesFrom = "${data.aws_cloudfront_distribution.website.arn}:public"
  })

  lifecycle {
    prevent_destroy = true
  }
}

# Find my existing CloudFront distribution that serves the website
data "aws_cloudfront_distribution" "website" {
  id = var.existing_cloudfront_distribution_id
}

# Find my existing Route53 hosted zone for DNS (if you manage DNS)
data "aws_route53_zone" "website" {
  count = var.manage_dns ? 1 : 0
  name  = var.domain_name
}

# Find my existing SSL certificate for HTTPS
data "aws_acm_certificate" "website" {
  provider    = aws.us_east_1
  domain      = var.domain_name
  statuses    = ["ISSUED"]
  most_recent = true
}

# =============================================================================
# SECURE YOUR EXISTING S3 BUCKET
# =============================================================================
# Add security features to my existing S3 bucket without breaking it
# =============================================================================

# Turn on file versioning so you can recover deleted or changed files
resource "aws_s3_bucket_versioning" "website" {
  bucket = aws_s3_bucket.website.id

  versioning_configuration {
    status = "Enabled"
  }

  lifecycle {
    prevent_destroy = true # Don't accidentally delete this setting
  }
}

# Encrypt files stored in my S3 bucket
resource "aws_s3_bucket_server_side_encryption_configuration" "website" {
  bucket = aws_s3_bucket.website.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # Use AWS's free encryption
    }
  }

  lifecycle {
    prevent_destroy = true # Don't accidentally remove encryption
  }
}

# Block public access to prevent accidental exposure
resource "aws_s3_bucket_public_access_block" "website" {
  bucket = aws_s3_bucket.website.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true

  lifecycle {
    prevent_destroy = true # Keep security settings safe
  }
}

# Lifecycle hygiene for the versioned website bucket (POAM-006, SI-12): clean up
# incomplete multipart uploads and old non-current versions so storage can't grow
# unbounded. Current object versions (the live site) are never expired.
resource "aws_s3_bucket_lifecycle_configuration" "website" {
  bucket = aws_s3_bucket.website.id

  rule {
    id     = "hygiene"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
    noncurrent_version_expiration { noncurrent_days = 90 }
  }
}

# =============================================================================
# CLOUDFRONT RESPONSE HEADERS POLICY
# =============================================================================
# Defines the security headers (HSTS, CSP, etc.) the CDN attaches to every
# response. The CloudFront distribution itself is managed outside of Terraform
# (referenced as a data source above), so this policy is created here and must
# then be attached to the distribution's default cache behavior — see the
# `cloudfront_response_headers_policy_id` output for the manual attach step.
#
# CSP note: script-src is strict 'self' — no third-party script origins and no
# inline scripts. KaTeX (math rendering on the eigenvalue research paper) is now
# self-hosted under /assets/vendor/katex/ instead of cdn.jsdelivr.net, and its
# init call lives in /assets/vendor/katex/katex-init.js rather than an inline
# onload handler, so no CDN or inline-script allowance is needed (SA-9 / KSI-3IR:
# removes a third-party supply-chain vector). style-src is 'self' only: no page
# loads KaTeX any more (the eigenvalue paper is a redirect stub), and no page carries
# inline styles. The live policy is in bootstrap/cloudfront.tf; this one is unused.
# media-src allows the operator's podcast audio (ochelli.com, and libsyn's
# traffic.libsyn.com, which redirects to a signed URL on content.libsyn.com; CSP
# checks every redirect hop) and frame-src allows embedded YouTube videos — the
# only remaining external origins, none of which can execute script in this origin.
# =============================================================================
resource "aws_cloudfront_response_headers_policy" "website" {
  count = var.create_response_headers_policy ? 1 : 0

  name    = "${replace(var.domain_name, ".", "-")}-security-headers"
  comment = "Baseline security headers for ${var.domain_name}"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }

    content_type_options {
      override = true
    }

    frame_options {
      frame_option = "DENY"
      override     = true
    }

    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }

    content_security_policy {
      content_security_policy = join("; ", [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "media-src 'self' https://ochelli.com https://traffic.libsyn.com https://content.libsyn.com",
        "frame-src https://www.youtube.com https://www.youtube-nocookie.com",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
      ])
      override = true
    }

    xss_protection {
      mode_block = true
      protection = true
      override   = true
    }
  }
}

# Set up permissions so only CloudFront can access my S3 bucket
resource "aws_s3_bucket_policy" "website" {
  bucket     = aws_s3_bucket.website.id
  depends_on = [aws_s3_bucket_public_access_block.website]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowCloudFrontServicePrincipal"
        Effect = "Allow"
        Principal = {
          Service = "cloudfront.amazonaws.com"
        }
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.website.arn}/*"
        Condition = {
          StringEquals = {
            "AWS:SourceArn" = data.aws_cloudfront_distribution.website.arn
          }
        }
      },
      # Deny any request not made over TLS (SC-8 / SC-13; Prowler
      # s3_bucket_secure_transport_policy). Preventive guardrail, not detective.
      {
        Sid       = "DenyNonTLS"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.website.arn,
          "${aws_s3_bucket.website.arn}/*",
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
    ]
  })
}

# =============================================================================
# SET UP DNS MONITORING (OPTIONAL)
# =============================================================================
# These resources monitor my DNS queries if you want that information. These resources are only created if you enable DNS logging.
# =============================================================================

# Create a place to store DNS query logs
resource "aws_cloudwatch_log_group" "route53_query_log" {
  count             = var.manage_dns && var.enable_route53_logging ? 1 : 0
  name              = "/aws/route53/${var.domain_name}"
  retention_in_days = 365                     # 1-year retention (AU-11, POAM-017)
  kms_key_id        = aws_kms_key.at_rest.arn # customer-CMK at rest (POAM-018)

  tags = merge(local.cls.security_tooling, {
    Name               = "${var.domain_name}-route53-logs"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Public"
    Owner              = var.owner
  })

  lifecycle {
    create_before_destroy = true
  }
}

# Actually start logging DNS queries
resource "aws_route53_query_log" "website" {
  count                    = var.manage_dns && var.enable_route53_logging ? 1 : 0
  depends_on               = [aws_cloudwatch_log_group.route53_query_log]
  cloudwatch_log_group_arn = aws_cloudwatch_log_group.route53_query_log[0].arn
  zone_id                  = data.aws_route53_zone.website[0].zone_id
}

# =============================================================================
# PREPARE COMPLIANCE MONITORING FUNCTION
# =============================================================================
# Get the deployment package ready for the Lambda function
# =============================================================================

# Find the zip file containing the monitoring function code
data "local_file" "lambda_zip" {
  filename = "./opa-compliance.zip"
}

# =============================================================================
# CREATE PERMISSIONS FOR MONITORING FUNCTION
# =============================================================================
# Set up AWS permissions so the Lambda function can do its job
# =============================================================================

# Create a role that defines what the monitoring function is allowed to do
resource "aws_iam_role" "lambda_opa" {
  name = "${replace(var.domain_name, ".", "-")}-lambda-opa-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })

  tags = merge(local.cls.identity_secrets_internal, {
    Name               = "${var.domain_name}-lambda-opa-role"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

# Define the specific permissions the monitoring function needs
resource "aws_iam_role_policy" "lambda_opa" {
  name = "${replace(var.domain_name, ".", "-")}-lambda-opa-policy"
  role = aws_iam_role.lambda_opa.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${var.aws_region}:*:log-group:/aws/lambda/${replace(var.domain_name, ".", "-")}-opa-compliance:*"
      },
      {
        # Decrypt the Lambda's customer-CMK-encrypted environment variables
        # (POAM-011). kms:Decrypt only — the function never encrypts.
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.at_rest.arn]
      },
      {
        # Sign the runtime KSI signal and read the public key for publication
        # (POAM-002). Scoped to the asymmetric signing key only.
        Effect   = "Allow"
        Action   = ["kms:Sign", "kms:GetPublicKey"]
        Resource = [aws_kms_key.runtime_signing.arn]
      },
      {
        # Send failed async invocations to the dead-letter queue (POAM-013).
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = [aws_sqs_queue.compliance_dlq[0].arn]
      },
      {
        # Minimum read access the runtime KSI emitter needs to build the
        # {resource: {...}} input that policies.rego (compiled to Wasm)
        # evaluates. The actions match the bucket-attribute checks the Rego
        # rules look for: encryption, versioning, public-access-block, and
        # required tags. ListBucket is intentionally absent; the Lambda
        # enumerates nothing.
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:GetBucketVersioning",
          "s3:GetEncryptionConfiguration",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketTagging"
        ]
        Resource = [
          aws_s3_bucket.website.arn,
          "${aws_s3_bucket.website.arn}/*"
        ]
      },
      {
        # The emitter re-validates every object_store component in the
        # canonical inventory, so it needs the same bucket-attribute reads on
        # the audit buckets. Bucket-level configuration metadata only —
        # deliberately no s3:GetObject here, so the Lambda can never read the
        # access logs or the trail events themselves.
        #
        # EVERY object_store component in the inventory must appear here. A
        # bucket that is inventoried but unreadable is not silently skipped:
        # the transformer records the failed reads and the gate raises
        # resource_read_error, so the omission surfaces as an unassessed
        # resource rather than as fabricated security findings. The CloudTrail
        # bucket was inventoried without this grant and produced exactly that
        # failure mode, and so did the Terraform state bucket when the
        # bootstrap stack entered the inventory (tests/system/test_runtime_bucket_reads.py
        # now fails a PR that inventories a bucket without adding it here).
        Effect = "Allow"
        Action = [
          "s3:GetBucketVersioning",
          "s3:GetEncryptionConfiguration",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketTagging"
        ]
        Resource = [
          aws_s3_bucket.logs.arn,
          aws_s3_bucket.cloudtrail.arn,
          # The Terraform state bucket belongs to the bootstrap stack, so it is
          # named by convention rather than referenced. Configuration metadata
          # only: the Lambda can never read the state itself.
          "arn:aws:s3:::${replace(var.domain_name, ".", "-")}-tfstate"
        ]
      },
      {
        # The runtime KSI emitter publishes its signal, its signing public key and
        # the security settings export (SCG-ENH-EXP) back to /.well-known/ on the
        # same bucket. Scoped to exactly those three keys so the Lambda cannot
        # overwrite arbitrary site content.
        Effect = "Allow"
        Action = [
          "s3:PutObject"
        ]
        Resource = [
          "${aws_s3_bucket.website.arn}/.well-known/ksi-signal-runtime.json",
          "${aws_s3_bucket.website.arn}/.well-known/runtime-signing-pubkey.pem",
          "${aws_s3_bucket.website.arn}/.well-known/security-settings.json"
        ]
      },
      {
        # Read-only config inspection of the one CloudFront distribution this
        # site uses. CloudFront supports resource-level permissions for these
        # specific Get* actions on a distribution ARN, so the Lambda cannot
        # read other distributions in the account.
        Effect = "Allow"
        Action = [
          "cloudfront:GetDistributionConfig",
          "cloudfront:GetDistribution"
        ]
        Resource = data.aws_cloudfront_distribution.website.arn
      },
      {
        # Live status of the compute and operations resources the inventory
        # lists (VDR-TFR-MVX; lambda/status.js, policy/runtime_status.rego).
        # Read-only, and scoped to this system's name prefix in this account
        # and region. DescribeLogGroups authorizes against the account's
        # log-group list, so it alone carries the log-group wildcard.
        Effect = "Allow"
        Action = [
          "lambda:GetFunctionConfiguration",
          "lambda:ListTags",
          "logs:ListTagsForResource",
          "cloudwatch:DescribeAlarms",
          "cloudwatch:ListTagsForResource",
          "events:DescribeRule",
          "events:ListTagsForResource",
          "sns:GetTopicAttributes",
          "sns:ListTagsForResource",
          "sqs:GetQueueAttributes",
          "sqs:ListQueueTags",
          "dynamodb:DescribeTable",
          "dynamodb:DescribeContinuousBackups",
        ]
        Resource = [
          "arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.current.account_id}:function:${local.status_prefix}-*",
          "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.status_prefix}-*",
          "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/apigateway/${local.status_prefix}-*",
          "arn:aws:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${local.status_prefix}-*",
          "arn:aws:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/${local.status_prefix}-*",
          "arn:aws:sns:${var.aws_region}:${data.aws_caller_identity.current.account_id}:${local.status_prefix}-*",
          "arn:aws:sqs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:${local.status_prefix}-*",
          "arn:aws:dynamodb:${var.aws_region}:${data.aws_caller_identity.current.account_id}:table/${local.status_prefix}-*",
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:*"
      },
      ],
      # The app's user pool and API have generated IDs, so they are named
      # exactly, and only when the app is deployed.
      [for pool in aws_cognito_user_pool.silk_reeling : {
        Effect   = "Allow"
        Action   = ["cognito-idp:DescribeUserPool"]
        Resource = pool.arn
      }],
      [for api in aws_apigatewayv2_api.silk_reeling : {
        Effect = "Allow"
        Action = ["apigateway:GET"]
        Resource = [
          "arn:aws:apigateway:${var.aws_region}::/apis/${api.id}",
          "arn:aws:apigateway:${var.aws_region}::/apis/${api.id}/stages",
        ]
      }],
      # Keys, the certificate, DNSSEC and the trail (lambda/status.js,
      # policy/runtime_status_security.rego): read-only, each named exactly.
      [
        {
          Effect = "Allow"
          Action = ["kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:ListResourceTags"]
          Resource = concat(
            [aws_kms_key.at_rest.arn, aws_kms_key.runtime_signing.arn],
            aws_kms_key.dnssec_ksk[*].arn,
            aws_kms_key.silk_reeling[*].arn,
          )
        },
        {
          Effect   = "Allow"
          Action   = ["acm:DescribeCertificate", "acm:ListTagsForCertificate"]
          Resource = data.aws_acm_certificate.website.arn
        },
        {
          Effect   = "Allow"
          Action   = ["cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags"]
          Resource = aws_cloudtrail.management.arn
        },
      ],
      [for zone in data.aws_route53_zone.website : {
        Effect   = "Allow"
        Action   = ["route53:GetDNSSEC", "route53:ListTagsForResource"]
        Resource = zone.arn
      }],
      # IAM principals, the account and the security services
      # (lambda/status.js, policy/runtime_status_iam.rego): read-only, each
      # principal named exactly. Those of the bootstrap stack are named by
      # convention (local.bootstrap_iam), as the state bucket is above.
      [
        {
          Effect = "Allow"
          Action = ["iam:GetRole", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:GetRolePolicy"]
          Resource = concat(
            [aws_iam_role.lambda_opa.arn],
            aws_iam_role.evidence_watchdog[*].arn,
            aws_iam_role.silk_reeling[*].arn,
            [for n in local.bootstrap_iam.roles : "${local.iam_arn_prefix}:role/${n}"],
          )
        },
        {
          Effect = "Allow"
          Action = [
            "iam:GetUser", "iam:ListUserPolicies", "iam:ListAttachedUserPolicies",
            "iam:GetLoginProfile", "iam:ListMFADevices", "iam:ListAccessKeys",
          ]
          Resource = [for n in local.bootstrap_iam.users : "${local.iam_arn_prefix}:user/${n}"]
        },
        {
          Effect   = "Allow"
          Action   = ["iam:ListGroupPolicies", "iam:ListAttachedGroupPolicies"]
          Resource = [for n in local.bootstrap_iam.groups : "${local.iam_arn_prefix}:group/${n}"]
        },
        {
          Effect   = "Allow"
          Action   = ["iam:GetPolicy", "iam:GetPolicyVersion"]
          Resource = [for n in local.bootstrap_iam.policies : "${local.iam_arn_prefix}:policy/${n}"]
        },
        {
          Effect   = "Allow"
          Action   = ["iam:GetOpenIDConnectProvider"]
          Resource = "${local.iam_arn_prefix}:oidc-provider/token.actions.githubusercontent.com"
        },
        {
          # Account-level reads: IAM authorizes these against no resource, so
          # "*" is the only form; both return settings, never credentials.
          Effect   = "Allow"
          Action   = ["iam:GetAccountSummary", "iam:GetAccountPasswordPolicy"]
          Resource = "*"
        },
        {
          Effect   = "Allow"
          Action   = ["access-analyzer:GetAnalyzer"]
          Resource = aws_accessanalyzer_analyzer.external_access.arn
        },
        {
          Effect   = "Allow"
          Action   = ["guardduty:GetDetector"]
          Resource = aws_guardduty_detector.this.arn
        },
        {
          Effect   = "Allow"
          Action   = ["securityhub:DescribeHub", "securityhub:GetEnabledStandards"]
          Resource = aws_securityhub_account.this.arn
        },
      ],
    )
  })
}

locals {
  # The name prefix every resource the runtime status reader may read carries.
  status_prefix = replace(var.domain_name, ".", "-")

  iam_arn_prefix = "arn:aws:iam::${data.aws_caller_identity.current.account_id}"

  # IAM principals the bootstrap stack creates (infrastructure/bootstrap/),
  # which this stack cannot reference. A principal missing here is unreadable,
  # and the runtime signal reports it as resource_read_error.
  bootstrap_iam = {
    roles    = ["github-actions-deploy-oidc", "github-actions-evidence-nightly-oidc", "github-actions-plan-oidc", "github-actions-publish-oidc", "operator-admin"]
    users    = ["saydlette-dev", "readonly", "tap-samsite-collector"]
    groups   = ["operators", "read-only", "corroboration-collector"]
    policies = ["${local.status_prefix}-deploy-security-services"]
  }
}

# =============================================================================
# CREATE COMPLIANCE MONITORING FUNCTION
# =============================================================================
# This function runs daily to check if my infrastructure is still secure
# =============================================================================

# Create the actual monitoring function
# =============================================================================
# AT-REST ENCRYPTION CMK (POAM-011 / POAM-018)
# =============================================================================
# Customer-managed key for the compliance Lambda's environment variables and
# its CloudWatch log group. The public website bucket stays on SSE-S3 (AES-256):
# verified it holds only public content — pose extraction is client-side and the
# app persists nothing, so there is no sensitive data at rest there; the only
# sensitive at-rest data (the two app secrets) is already on the silk-reeling
# CMK. ~$1/month; bucket-key not needed (no S3 KMS here).
resource "aws_kms_key" "at_rest" {
  description             = "Customer-managed key for at-rest encryption of the compliance Lambda env vars and logs"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAMUserPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          ArnLike = {
            # Scope the logs-service grant to exactly the CMK-encrypted log
            # groups that use this key (compliance Lambda, evidence watchdog,
            # route53 query logs).
            "kms:EncryptionContext:aws:logs:arn" = [
              "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${replace(var.domain_name, ".", "-")}-opa-compliance",
              "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${replace(var.domain_name, ".", "-")}-evidence-watchdog",
              "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/route53/${var.domain_name}",
            ]
          }
        }
      },
      {
        # The evidence-alert SNS topic is encrypted with this key, and CloudWatch
        # alarms can only publish to it if they may use the key. Scoped to this
        # account's evidence alarms (evidence-sla-watchdog.tf), per the CloudWatch
        # confused-deputy guidance.
        Sid       = "AllowEvidenceAlarmsToPublishEncrypted"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          ArnLike      = { "aws:SourceArn" = "arn:aws:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${replace(var.domain_name, ".", "-")}-evidence-watchdog-*" }
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
    ]
  })

  tags = merge(local.cls.identity_secrets_public, {
    Name               = "${var.domain_name}-at-rest"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

resource "aws_kms_alias" "at_rest" {
  name          = "alias/${replace(var.domain_name, ".", "-")}-at-rest"
  target_key_id = aws_kms_key.at_rest.key_id
}

# Asymmetric signing key for the runtime KSI signal (POAM-002). The Lambda signs
# the canonical signal bytes so a consumer can verify the runtime signal against
# the published public key instead of trusting the well-known URL. ECC NIST P-256
# / SIGN_VERIFY; asymmetric keys do not support automatic rotation (rotation is a
# manual new-key + re-publish-pubkey operation, recorded as a residual in
# data/system/decisions.json). Key management is root-enabled / IAM-governed; the Lambda
# role holds kms:Sign + kms:GetPublicKey (above). Signing is not IAM-governed: the
# key policy denies kms:Sign to every principal but the runtime Lambda role, so a
# valid signature means the runtime emitter signed, whatever IAM is later granted
# (SCN-2026-047; infrastructure/policy/kms.rego).
resource "aws_kms_key" "runtime_signing" {
  description              = "Asymmetric key for signing the runtime KSI signal (POAM-002)"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAMUserPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "OnlyTheRuntimeSigns"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:Sign"
        Resource  = "*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.lambda_opa.arn } }
      },
    ]
  })

  tags = merge(local.cls.identity_secrets_public, {
    Name               = "${var.domain_name}-runtime-signing"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

resource "aws_kms_alias" "runtime_signing" {
  name          = "alias/${replace(var.domain_name, ".", "-")}-runtime-signing"
  target_key_id = aws_kms_key.runtime_signing.key_id
}

# =============================================================================
# DNSSEC (D-3)
# =============================================================================
# Signs the hosted zone so resolvers can authenticate DNS answers for the domain.
# Route 53 DNSSEC requires the key-signing key (KSK) to be a customer-managed
# asymmetric ECC_NIST_P256 key IN us-east-1, with a key policy that lets the
# Route 53 DNSSEC service use it. Enabling zone signing is safe without the parent
# DS record (validators treat the zone as unsigned until the DS is published); the
# DS record is emitted as an output and published at the registrar as a separate,
# operator-gated step. All gated on manage_dns.
resource "aws_kms_key" "dnssec_ksk" {
  count                    = var.manage_dns ? 1 : 0
  provider                 = aws.us_east_1
  description              = "DNSSEC key-signing key for ${var.domain_name} (D-3)"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAMUserPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowRoute53DNSSECService"
        Effect    = "Allow"
        Principal = { Service = "dnssec-route53.amazonaws.com" }
        Action    = ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"]
        Resource  = "*"
      },
      {
        Sid       = "AllowRoute53DNSSECCreateGrant"
        Effect    = "Allow"
        Principal = { Service = "dnssec-route53.amazonaws.com" }
        Action    = "kms:CreateGrant"
        Resource  = "*"
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } }
      },
    ]
  })

  tags = merge(local.cls.identity_secrets_public, {
    Name               = "${var.domain_name}-dnssec-ksk"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

resource "aws_kms_alias" "dnssec_ksk" {
  count         = var.manage_dns ? 1 : 0
  provider      = aws.us_east_1
  name          = "alias/${replace(var.domain_name, ".", "-")}-dnssec-ksk"
  target_key_id = aws_kms_key.dnssec_ksk[0].key_id
}

resource "aws_route53_key_signing_key" "this" {
  count                      = var.manage_dns ? 1 : 0
  hosted_zone_id             = data.aws_route53_zone.website[0].zone_id
  key_management_service_arn = aws_kms_key.dnssec_ksk[0].arn
  name                       = "${replace(var.domain_name, ".", "_")}_ksk"
  status                     = "ACTIVE"
}

# Turns on zone signing (ServeSignature = SIGNING). Safe without a parent DS
# record. To DISABLE later, remove the DS at the registrar first, wait the TTL,
# then disable signing — otherwise resolvers that cached the DS will fail.
resource "aws_route53_hosted_zone_dnssec" "this" {
  count          = var.manage_dns ? 1 : 0
  hosted_zone_id = data.aws_route53_zone.website[0].zone_id
  depends_on     = [aws_route53_key_signing_key.this]
}

# Explicit, customer-CMK-encrypted log group for the compliance Lambda (POAM-018)
# with an explicit Moderate retention. Lambda would otherwise auto-create this
# group unencrypted; it already exists, so the deploy imports it before apply.
resource "aws_cloudwatch_log_group" "opa_compliance" {
  count             = var.create_lambda_compliance ? 1 : 0
  name              = "/aws/lambda/${replace(var.domain_name, ".", "-")}-opa-compliance"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.at_rest.arn

  tags = merge(local.cls.security_tooling, {
    Name               = "${var.domain_name}-opa-compliance-logs"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

# Dead-letter queue for the compliance Lambda's failed async invocations
# (POAM-013, SI-4). SSE-SQS managed encryption; 14-day retention so a failed
# daily run is retained for inspection.
resource "aws_sqs_queue" "compliance_dlq" {
  count                     = var.create_lambda_compliance ? 1 : 0
  name                      = "${replace(var.domain_name, ".", "-")}-opa-compliance-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true

  tags = merge(local.cls.security_tooling_internal, {
    Name               = "${var.domain_name}-opa-compliance-dlq"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

resource "aws_lambda_function" "opa_compliance" {
  count = var.create_lambda_compliance ? 1 : 0

  filename         = "./opa-compliance.zip"
  function_name    = "${replace(var.domain_name, ".", "-")}-opa-compliance"
  role             = aws_iam_role.lambda_opa.arn
  handler          = "index.handler"
  runtime          = "nodejs22.x"
  timeout          = 60
  source_code_hash = data.local_file.lambda_zip.content_base64sha256

  # Customer-CMK encryption of the environment variables (POAM-011).
  kms_key_arn = aws_kms_key.at_rest.arn

  # Dead-letter queue for failed async (EventBridge) invocations (POAM-013, SI-4):
  # a failed daily run is captured for inspection instead of being silently lost.
  dead_letter_config {
    target_arn = aws_sqs_queue.compliance_dlq[0].arn
  }

  # The deploy role's kms:Encrypt grant is scoped by alias, so the alias must
  # exist before this function's env is encrypted (otherwise a from-scratch
  # apply could race the Lambda update ahead of alias creation).
  depends_on = [aws_cloudwatch_log_group.opa_compliance, aws_kms_alias.at_rest]

  environment {
    variables = {
      # The runtime emitter derives the signing-key alias from S3_BUCKET
      # (alias/<domain-with-dashes>-runtime-signing); no separate key env var is
      # injected. The kms:Sign / kms:GetPublicKey grant on the role is scoped to
      # aws_kms_key.runtime_signing and authorizes use via that alias.
      S3_BUCKET = aws_s3_bucket.website.id
    }
  }

  # ReceivesFrom (see aws_s3_bucket.website): the schedule that invokes it.
  tags = merge(local.cls.security_tooling, var.create_eventbridge_rules ? {
    ReceivesFrom = "${aws_cloudwatch_event_rule.opa_compliance[0].arn}:public"
    } : {}, {
    Name               = "${var.domain_name}-opa-compliance"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

# =============================================================================
# SET UP AUTOMATIC COMPLIANCE CHECKING
# =============================================================================
# Schedule the monitoring function to run regularly
# =============================================================================

# Create a schedule that triggers compliance checks
resource "aws_cloudwatch_event_rule" "opa_compliance" {
  count = var.create_eventbridge_rules ? 1 : 0

  name                = "${replace(var.domain_name, ".", "-")}-opa-compliance"
  description         = "Trigger OPA compliance checks"
  schedule_expression = var.compliance_check_schedule

  tags = merge(local.cls.internal_tooling_low, {
    Name               = "${var.domain_name}-opa-compliance"
    Environment        = var.environment
    CostCenter         = var.cost_center
    DataClassification = "Internal"
    Owner              = var.owner
  })
}

# Connect the schedule to the monitoring function
resource "aws_cloudwatch_event_target" "lambda" {
  count = var.create_eventbridge_rules && var.create_lambda_compliance ? 1 : 0

  rule      = aws_cloudwatch_event_rule.opa_compliance[0].name
  target_id = "TriggerLambdaTarget"
  arn       = aws_lambda_function.opa_compliance[0].arn
}

# Give the schedule permission to run the monitoring function
resource "aws_lambda_permission" "allow_eventbridge" {
  count = var.create_eventbridge_rules && var.create_lambda_compliance ? 1 : 0

  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.opa_compliance[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.opa_compliance[0].arn
}