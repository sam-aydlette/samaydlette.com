# =============================================================================
# BOOTSTRAP: GitHub OIDC deploy role  (assessment POAM-001, Task 2)
# =============================================================================
# Operator-applied (not CI). Replaces the long-lived github-actions-deploy IAM
# user/access-key with a role the workflow assumes via GitHub OIDC. See README.md.
# =============================================================================

terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# CloudFront and its ACM certificate live in us-east-1 (ACM certs for CloudFront
# must be issued there). CloudFront itself is global, but the cert data source
# must read from us-east-1. See cloudfront.tf.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
}

# Classification tags for the bootstrap stack's resources, per
# docs/policies/resource-tagging-standard.md and the keys the OPA gate requires
# (infrastructure/policy/config/data.json). The main stack gets the constant axes
# from provider default_tags; here they are merged per resource instead, so a
# tagging change touches only the resources it names. Operational values match
# infrastructure/variables.tf.
locals {
  bootstrap_tags = {
    Environment = "prod"
    CostCenter  = "website-ops"
    Owner       = "sam-aydlette"
    AgencyScope = "multi" # SIMULATED (operator, 2026-12-15); no agency uses it
    OwnerRole   = "platform-operator"
    # Who classified the data and who judged the criticality (the main stack's
    # classification_constant carries the same values).
    DataClassifiedBy    = "isso"
    CriticalityJudgedBy = "isso"
  }

  bootstrap_cls = {
    # The OIDC provider and the CI roles: IAM authorization material, like the
    # main stack's identity_secrets_internal profile.
    identity_secrets_internal = { DataClassification = "Internal", DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "identity-secrets", ExposureIntent = "internal" }
    # The Terraform state bucket: actuates the whole stack's configuration and holds
    # IAM policy material, so internal rather than public.
    state_backend = { DataClassification = "Internal", DataSensitivity = "internal", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "platform-foundation", ExposureIntent = "internal" }
    # The state lock table: lock metadata only, no secrets.
    state_lock = { DataClassification = "Public", DataSensitivity = "public", MissionCriticality = "moderate", InternetReachable = "false", Archetype = "platform-foundation", ExposureIntent = "internal" }
    # The CloudFront distribution: the public edge serving the site and the app.
    public_edge = { DataClassification = "Public", DataSensitivity = "public", MissionCriticality = "moderate", InternetReachable = "true", Archetype = "public-edge", ExposureIntent = "public-edge", ExposureRationale = "CloudFront: internet requests for the site and the app land here" }
  }
}

variable "aws_region" {
  type    = string
  default = "us-east-2"
}

variable "github_repo" {
  type        = string
  description = "owner/repo allowed to assume the deploy role"
  default     = "sam-aydlette/samaydlette.com"
}

variable "deploy_environment" {
  type        = string
  description = "GitHub Environment the Deploy Infrastructure job runs in (its OIDC sub is environment-scoped)."
  default     = "prod"
}

# The legacy IAM user's managed policies — reattached to the role so the deploy
# keeps the exact same scope at cutover (no regression). Consolidating these
# into one least-privilege policy is a tracked follow-up.
variable "legacy_deploy_policy_names" {
  type = list(string)
  default = [
    "GitHubActions-TerraformDataSources",
    "GitHubActions-SilkReeling",
    "github-actions-deploy",
    "github_policy_3",
    "github_actions_3",
    "github_actions_read_write",
    "github_action_read_2",
  ]
}

variable "domain_name" {
  type        = string
  default     = "samaydlette.com"
  description = "Site domain; used to build the log-group ARNs and CMK alias names the deploy role manages."
}

data "aws_caller_identity" "current" {}

# GitHub's OIDC identity provider. AWS validates the token against its own trust
# store; the thumbprint is still required by the API.
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]

  tags = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "github-actions-oidc" })
}

# Trust policy: ONLY the Deploy Infrastructure job, running in this repo's `prod`
# GitHub Environment, may assume the role. That environment requires a human
# reviewer, so deploy credentials exist only after an approved deploy starts.
#
# Pull requests and main-branch pushes used to be trusted too, because the
# compliance-check job planned with this role. That gave every PR run the full
# deploy permission set without the approval gate. compliance-check now assumes
# the read-only plan role (plan-role.tf), so nothing outside the approved deploy
# needs these permissions (SCN-2026-005).
data "aws_iam_policy_document" "trust" {
  # Only system-deploy.yml as merged to main, in the reviewed environment, and
  # only when the deploy workflow calls it. The sub is environment-scoped, not
  # ref-scoped, because the job runs in a GitHub Environment.
  statement {
    sid     = "CalledSystemDeploy"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:${var.deploy_environment}"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository_id"
      values   = [var.github_repository_id]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${var.github_repo}/.github/workflows/system-deploy.yml@refs/heads/main"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:workflow"
      values   = [var.deploy_workflow_name]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name                 = "github-actions-deploy-oidc"
  description          = "CI deploy role assumed via GitHub OIDC (POAM-001). Trust restricted to this repo's prod environment (reviewer-gated)."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600

  tags = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "github-actions-deploy-oidc" })
}

# Reattach the legacy user's managed policies to the role (same scope).
resource "aws_iam_role_policy_attachment" "legacy" {
  for_each   = toset(var.legacy_deploy_policy_names)
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/${each.value}"
}

# Reconciliation-gate read permissions (the live-state enumeration the gate runs
# during deploy). Mirrors the reconcile-gate-readonly inline policy that was on
# the legacy user. Read-only; metadata only (no secretsmanager:GetSecretValue).
data "aws_iam_policy_document" "reconcile_reads" {
  # checkov:skip=CKV_AWS_356:Read-only account-enumeration actions (List*/Describe*/apigateway:GET) cannot be resource-scoped; the Action list is explicit and read-only, no write or admin. Documented false positive.
  statement {
    effect = "Allow"
    actions = [
      "lambda:ListFunctions",
      "apigateway:GET",
      "secretsmanager:ListSecrets",
      "kms:ListKeys",
      "kms:ListAliases",
      "kms:DescribeKey",
      "s3:ListAllMyBuckets",
      "logs:DescribeLogGroups",
      # Invariant (a): every IAM user in the account must be in the inventory.
      "iam:ListUsers",
      # Reconciliation invariant (i): read live resource tags to assert they
      # match the inventory's projected classification. Read-only, metadata only.
      "tag:GetResources",
    ]
    # Resource "*" is required: these are account-wide enumeration actions
    # (List*/Describe*/apigateway:GET) that do not support resource-level
    # scoping. The Action list is explicit and read-only — no wildcard action,
    # no write or admin permission. (CodeGuard iac-security: reviewed exception.)
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "reconcile_reads" {
  # checkov:skip=CKV_AWS_356:Read-only account-enumeration actions cannot be resource-scoped; explicit read-only Action list, no write or admin. Documented false positive.
  name   = "reconcile-gate-readonly"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.reconcile_reads.json
}

# The deploy's Silk Reeling runtime check (POAM-038, scripts/apps/silk-reeling/
# runtime-check.sh) asks the running function which Cognito settings it sees and
# compares them with Terraform. The API Gateway has no unauthenticated route to
# reach it through, so the check invokes the function directly. One action, one
# function; it cannot change the function or read its environment.
data "aws_iam_policy_document" "runtime_check_invoke" {
  statement {
    sid       = "InvokeSilkReelingForRuntimeCheck"
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = ["arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.current.account_id}:function:${local.domain_dashed}-silk-reeling"]
  }
}

resource "aws_iam_role_policy" "runtime_check_invoke" {
  name   = "silk-reeling-runtime-check-invoke"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.runtime_check_invoke.json
}

# Task 6 (POAM-011/018): permissions the deploy role needs to manage the at-rest
# CMK-encrypted log groups and to encrypt the Lambda env blocks. Added here (not
# in the main state) because this is the deploy identity itself; applied live and
# recorded here so live and IaC stay in sync. Mirrors the inline policies on the
# role: compliance-logs-management and compliance-kms-encrypt.
locals {
  domain_dashed = replace(var.domain_name, ".", "-")
}

# Manage the compliance Lambda + route53 query log groups (tags, retention, KMS
# association). Scoped to exactly those two log-group ARNs — least privilege.
data "aws_iam_policy_document" "compliance_logs" {
  # checkov:skip=CKV_AWS_356:logs:PutResourcePolicy/DescribeResourcePolicies are account-level actions that do not support resource-level scoping; the log-group management statement is ARN-scoped. Documented exception.
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogGroup",
      "logs:DeleteLogGroup",
      "logs:PutRetentionPolicy",
      "logs:DeleteRetentionPolicy",
      "logs:AssociateKmsKey",
      "logs:DisassociateKmsKey",
      "logs:ListTagsForResource",
      "logs:TagResource",
      "logs:UntagResource",
      "logs:TagLogGroup",
      "logs:UntagLogGroup",
    ]
    resources = [
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.domain_dashed}-opa-compliance*",
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/route53/${var.domain_name}*",
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.domain_dashed}-silk-reeling*",
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/apigateway/${local.domain_dashed}-silk-reeling*",
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.domain_dashed}-evidence-watchdog*",
    ]
  }
  statement {
    # HTTP API (and CloudFront) access logging deliver through the CloudWatch Logs
    # vended-logs path, so the deploy role needs the log-resource-policy + the
    # log-delivery actions. All are account-level and do not support resource
    # scoping.
    sid    = "ManageVendedLogDelivery"
    effect = "Allow"
    actions = [
      "logs:PutResourcePolicy", "logs:DeleteResourcePolicy", "logs:DescribeResourcePolicies",
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery", "logs:ListLogDeliveries",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "compliance_logs" {
  # checkov:skip=CKV_AWS_356:logs:PutResourcePolicy is account-level and cannot be resource-scoped; log-group actions are ARN-scoped. Documented exception.
  name   = "compliance-logs-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.compliance_logs.json
}

# Encrypt the Lambda environment blocks with the app CMKs. KMS alias-based
# scoping requires Resource "*" plus a kms:ResourceAliases condition that limits
# the grant to exactly the two app keys (at-rest + silk-reeling) — this is the
# AWS-recommended pattern for alias-scoped access and avoids embedding rotation-
# unstable key IDs in IaC.
data "aws_iam_policy_document" "compliance_kms" {
  # checkov:skip=CKV_AWS_356:KMS alias-based scoping requires Resource "*"; the kms:ResourceAliases condition restricts the grant to two specific app-key aliases. No write to key policy, no admin. Documented exception.
  statement {
    sid    = "EncryptAndGrantAppCmkForLambdaEnv"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
      "kms:CreateGrant",
    ]
    resources = ["*"]
    condition {
      test     = "ForAnyValue:StringEquals"
      variable = "kms:ResourceAliases"
      values = [
        "alias/${local.domain_dashed}-at-rest",
        "alias/${local.domain_dashed}-silk-reeling",
      ]
    }
  }
}

resource "aws_iam_role_policy" "compliance_kms" {
  # checkov:skip=CKV_AWS_356:KMS alias-scoped grant; Resource "*" is constrained by the kms:ResourceAliases condition to two specific app keys. Documented exception.
  name   = "compliance-kms-encrypt"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.compliance_kms.json
}

# Route 53 DNSSEC management for the deploy role (Task 5 PR B / D-3): create the
# key-signing key and enable/disable zone signing. KMS create/manage for the KSK
# is already covered by the role's account-wide kms:CreateKey/PutKeyPolicy grant.
data "aws_route53_zone" "site" {
  name = var.domain_name
}

data "aws_iam_policy_document" "dnssec_management" {
  statement {
    sid    = "ManageZoneDNSSEC"
    effect = "Allow"
    actions = [
      "route53:CreateKeySigningKey",
      "route53:DeleteKeySigningKey",
      "route53:ActivateKeySigningKey",
      "route53:DeactivateKeySigningKey",
      "route53:GetDNSSEC",
      "route53:EnableHostedZoneDNSSEC",
      "route53:DisableHostedZoneDNSSEC",
    ]
    resources = ["arn:aws:route53:::hostedzone/*"]
  }
  statement {
    # The site's DNS records (apex and www aliases to CloudFront, ACM
    # validation CNAMEs) are managed in the application stack, adopted from
    # hand-made records. Scoped to this system's hosted zone only.
    sid    = "ManageSiteRecords"
    effect = "Allow"
    actions = [
      "route53:ChangeResourceRecordSets",
      "route53:ListResourceRecordSets",
      "route53:GetHostedZone",
    ]
    resources = [data.aws_route53_zone.site.arn]
  }
  statement {
    # Provider polls change status after enabling/disabling signing.
    # GetChange supports the change resource type, so scope it rather than "*".
    sid       = "ReadChangeStatus"
    effect    = "Allow"
    actions   = ["route53:GetChange"]
    resources = ["arn:aws:route53:::change/*"]
  }
  statement {
    # CreateKeySigningKey requires the *caller* (not just the key policy) to hold
    # these KMS actions on the KSK. Scoped to us-east-1 KMS keys, where Route 53
    # DNSSEC keys must live and the only SIGN_VERIFY key is the DNSSEC KSK.
    sid    = "UseKskForDNSSEC"
    effect = "Allow"
    actions = [
      "kms:DescribeKey",
      "kms:GetPublicKey",
      "kms:Sign",
      "kms:CreateGrant",
    ]
    resources = ["arn:aws:kms:us-east-1:${data.aws_caller_identity.current.account_id}:key/*"]
  }
}

resource "aws_iam_role_policy" "dnssec_management" {
  name   = "dnssec-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.dnssec_management.json
}

# Task 7 (POAM-005): permissions to create and configure the access-log bucket
# and to turn on server access logging for the website bucket. Scoped to those
# two buckets.
data "aws_iam_policy_document" "log_bucket_management" {
  statement {
    # Create + configure the log bucket. The aws_s3_bucket Read refreshes ~18
    # bucket sub-configs (CORS, website, replication, object-lock, ...), so the
    # read side uses s3:Get* scoped to this one bucket rather than enumerating
    # every Get action (and risking a missed one). Writes are explicit.
    sid    = "ManageLogBucket"
    effect = "Allow"
    actions = [
      "s3:CreateBucket", "s3:Get*", "s3:ListBucket",
      "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls",
      "s3:PutEncryptionConfiguration", "s3:PutBucketVersioning", "s3:PutLifecycleConfiguration",
      "s3:PutBucketPolicy", "s3:PutBucketTagging",
    ]
    resources = ["arn:aws:s3:::${local.domain_dashed}-logs"]
  }
  statement {
    # The website bucket is managed by the application stack (adopted from a
    # data source on 2026-11-23). Its aws_s3_bucket Read refreshes every bucket
    # sub-config, so the read side is s3:Get* on the bucket ARN, as for the log
    # bucket above; object reads need an object ARN and are not covered by it.
    # Tags are written explicitly; no bucket create or delete is granted.
    sid    = "WebsiteBucketConfig"
    effect = "Allow"
    actions = [
      "s3:Get*",
      "s3:PutBucketLogging",
      "s3:PutLifecycleConfiguration",
      "s3:PutBucketTagging",
    ]
    resources = ["arn:aws:s3:::${var.domain_name}"]
  }
}

# Task 8b (POAM-013): manage the compliance Lambda's dead-letter queue.
data "aws_iam_policy_document" "compliance_dlq" {
  statement {
    sid    = "ManageComplianceDlq"
    effect = "Allow"
    actions = [
      "sqs:CreateQueue", "sqs:DeleteQueue", "sqs:GetQueueAttributes",
      "sqs:SetQueueAttributes", "sqs:GetQueueUrl", "sqs:TagQueue",
      "sqs:UntagQueue", "sqs:ListQueueTags",
    ]
    resources = ["arn:aws:sqs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:${local.domain_dashed}-opa-compliance-dlq"]
  }
}

resource "aws_iam_role_policy" "compliance_dlq" {
  name   = "compliance-dlq-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.compliance_dlq.json
}

# Task 3 (POAM-021/022/023): manage the Silk Reeling Cognito user pool, client,
# and Hosted UI domain.
data "aws_iam_policy_document" "cognito_management" {
  # checkov:skip=CKV_AWS_356:cognito-idp:CreateUserPool/CreateUserPoolDomain/DescribeUserPoolDomain are account-level (a new pool/global domain has no pre-existing ARN); the pool/client management actions are scoped to userpool/*. Documented exception.
  statement {
    sid    = "ManageUserPool"
    effect = "Allow"
    actions = [
      "cognito-idp:DescribeUserPool", "cognito-idp:UpdateUserPool", "cognito-idp:DeleteUserPool",
      "cognito-idp:SetUserPoolMfaConfig", "cognito-idp:GetUserPoolMfaConfig",
      "cognito-idp:CreateUserPoolClient", "cognito-idp:DescribeUserPoolClient",
      "cognito-idp:UpdateUserPoolClient", "cognito-idp:DeleteUserPoolClient",
      "cognito-idp:ListUserPoolClients",
      "cognito-idp:CreateUserPoolDomain", "cognito-idp:DeleteUserPoolDomain",
      "cognito-idp:TagResource", "cognito-idp:UntagResource", "cognito-idp:ListTagsForResource",
    ]
    resources = ["arn:aws:cognito-idp:${var.aws_region}:${data.aws_caller_identity.current.account_id}:userpool/*"]
  }
  statement {
    # Account-level (no pre-existing resource ARN) or global-domain actions.
    sid    = "CreateAndDescribeGlobal"
    effect = "Allow"
    actions = [
      "cognito-idp:CreateUserPool",
      "cognito-idp:DescribeUserPoolDomain",
      "cognito-idp:ListUserPools",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "cognito_management" {
  # checkov:skip=CKV_AWS_356:CreateUserPool + DescribeUserPoolDomain are account/global-level and cannot be resource-scoped; pool/client actions are scoped to userpool/*. Documented exception.
  name   = "cognito-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.cognito_management.json
}

resource "aws_iam_role_policy" "log_bucket_management" {
  name   = "log-bucket-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.log_bucket_management.json
}

# The audit trail and its bucket (AU-2/AU-9/AU-11): the deploy role can read and
# tag them, and turn logging on. It cannot change what the trail records, where it
# delivers, or the bucket's policy, expiry, versioning or lock: any of those could
# silence the audit record or get it deleted (SCN-2026-092). To change one, or to
# create the trail in a new account, grant the action here first, apply this stack,
# deploy, then take it away again.
data "aws_iam_policy_document" "cloudtrail_management" {
  # checkov:skip=CKV_AWS_356:cloudtrail:DescribeTrails/ListTrails are account-level enumeration actions that do not support resource-level scoping; the management statement is ARN-scoped and excludes delete/stop. Documented exception.
  statement {
    sid    = "ManageManagementTrail"
    effect = "Allow"
    actions = [
      "cloudtrail:StartLogging", "cloudtrail:GetTrailStatus", "cloudtrail:GetTrail",
      "cloudtrail:GetEventSelectors",
      "cloudtrail:AddTags", "cloudtrail:RemoveTags", "cloudtrail:ListTags",
    ]
    resources = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.domain_dashed}-management"]
  }
  statement {
    sid       = "DescribeTrails"
    effect    = "Allow"
    actions   = ["cloudtrail:DescribeTrails", "cloudtrail:ListTrails"]
    resources = ["*"]
  }
  statement {
    # Terraform reads the bucket's settings on every plan.
    sid       = "ReadCloudTrailBucket"
    effect    = "Allow"
    actions   = ["s3:Get*", "s3:ListBucket", "s3:PutBucketTagging"]
    resources = ["arn:aws:s3:::${local.domain_dashed}-cloudtrail"]
  }
}

resource "aws_iam_role_policy" "cloudtrail_management" {
  # checkov:skip=CKV_AWS_356:cloudtrail:DescribeTrails/ListTrails cannot be resource-scoped; the management statement is ARN-scoped and excludes delete/stop. Documented exception.
  name   = "cloudtrail-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.cloudtrail_management.json
}

# What the deploy role may never do, whatever its other policies allow. The legacy
# policy GitHubActions-SilkReeling, which this stack attaches but does not manage,
# allows these on every key (DEC-049). A key's policy decides who may sign the
# runtime evidence and the DNS zone. An alias is denied too, because one grant above
# is scoped by alias. The legacy policies and the watchdog's grant below also let it
# write any permission into the functions' roles, so it could have made itself an
# administrator and undone all of this. To change a key policy, or a function's role,
# lift the action here first, apply this stack, deploy, then put it back.
resource "aws_iam_role_policy" "deploy_guardrails" {
  # checkov:skip=CKV_AWS_355:A Deny on Resource "*" is intended: it must cover every key and role in the account.
  name = "deploy-guardrails"
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "NeverChangeWhoControlsAKeyOrDecrypt"
      Effect = "Deny"
      Action = [
        "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:DisableKeyRotation",
        "kms:DeleteAlias", "kms:UpdateAlias", "kms:Decrypt", "kms:ReEncrypt*",
      ]
      Resource = "*"
      }, {
      Sid    = "NeverGrantPermissions"
      Effect = "Deny"
      Action = [
        "iam:CreateRole", "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
        "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
      ]
      Resource = "*"
    }]
  })
}

# Evidence SLA watchdog (infrastructure/watchdog.tf; CA-7, SI-4, IR-6): what the
# deploy role needs to create and maintain the watchdog's role, hourly schedule,
# alert topic and alarms. Every statement is scoped to those resources by name.
# The Lambda function itself is already covered by the existing function grants
# on samaydlette-com-*, and its log group by compliance-logs-management above.
# Nothing here can publish to the topic or subscribe to it: the email
# subscription is created out of band so no address enters Terraform state.
data "aws_iam_policy_document" "evidence_watchdog_management" {
  statement {
    sid    = "ManageWatchdogRole"
    effect = "Allow"
    actions = [
      "iam:CreateRole", "iam:GetRole", "iam:DeleteRole", "iam:UpdateRole",
      "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole", "iam:ListRoleTags",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy", "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
    ]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${local.domain_dashed}-evidence-watchdog-role"]
  }
  statement {
    sid       = "PassWatchdogRoleToLambdaOnly"
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${local.domain_dashed}-evidence-watchdog-role"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
  statement {
    sid    = "ManageWatchdogSchedule"
    effect = "Allow"
    actions = [
      "events:PutRule", "events:DescribeRule", "events:DeleteRule", "events:EnableRule",
      "events:DisableRule", "events:PutTargets", "events:RemoveTargets", "events:ListTargetsByRule",
      "events:TagResource", "events:UntagResource", "events:ListTagsForResource",
    ]
    resources = ["arn:aws:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/${local.domain_dashed}-evidence-watchdog"]
  }
  statement {
    sid    = "ManageEvidenceAlertTopic"
    effect = "Allow"
    actions = [
      "sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:SetTopicAttributes",
      "sns:ListSubscriptionsByTopic", "sns:TagResource", "sns:UntagResource", "sns:ListTagsForResource",
    ]
    resources = ["arn:aws:sns:${var.aws_region}:${data.aws_caller_identity.current.account_id}:${local.domain_dashed}-evidence-alerts"]
  }
  statement {
    sid    = "ManageEvidenceAlarms"
    effect = "Allow"
    actions = [
      "cloudwatch:PutMetricAlarm", "cloudwatch:DescribeAlarms", "cloudwatch:DeleteAlarms",
      "cloudwatch:TagResource", "cloudwatch:UntagResource", "cloudwatch:ListTagsForResource",
    ]
    resources = ["arn:aws:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${local.domain_dashed}-evidence-watchdog-*"]
  }
}

resource "aws_iam_role_policy" "evidence_watchdog_management" {
  name   = "evidence-watchdog-management"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.evidence_watchdog_management.json
}

# AWS security services as evidence (infrastructure/security-services.tf): IAM
# Access Analyzer's account-level external-access analyzer and Amazon Inspector's
# Lambda scanning, whose findings the deploy reads into the VDR (2026-11-19); and
# AWS Config, Security Hub CSPM and GuardDuty (2026-11-21). Like the CloudTrail
# grant, this DELIBERATELY omits every delete, disable, stop, unsubscribe and
# update action (access-analyzer:DeleteAnalyzer, inspector2:Disable,
# config:StopConfigurationRecorder and Delete*, securityhub:DisableSecurityHub
# and BatchDisableStandards, guardduty:UpdateDetector and DeleteDetector): the
# automated deploy identity can turn these on and read them, never turn them
# off. Disabling any is an operator break-glass action with the operator's own
# credentials. Approved by the operator, 2026-11-19 and 2026-11-21.
data "aws_iam_policy_document" "security_services_management" {
  # checkov:skip=CKV_AWS_356:The inspector2, AWS Config and GuardDuty create/list calls do not support resource-level scoping; the analyzer, hub and detector statements are ARN-scoped and no statement can delete, stop or disable. Documented exception.
  statement {
    sid    = "ManageExternalAccessAnalyzer"
    effect = "Allow"
    actions = [
      "access-analyzer:CreateAnalyzer", "access-analyzer:GetAnalyzer",
      "access-analyzer:TagResource", "access-analyzer:UntagResource", "access-analyzer:ListTagsForResource",
      # The ListFindingsV2 API call is authorized by this older action name.
      "access-analyzer:ListFindings",
    ]
    resources = ["arn:aws:access-analyzer:${var.aws_region}:${data.aws_caller_identity.current.account_id}:analyzer/${local.domain_dashed}-external-access"]
  }
  statement {
    sid    = "InspectorLambdaScanning"
    effect = "Allow"
    actions = [
      "inspector2:Enable", "inspector2:BatchGetAccountStatus",
      "inspector2:ListCoverage", "inspector2:ListFindings",
    ]
    resources = ["*"]
  }
  statement {
    # AWS Config: record and deliver, never stop or delete. These calls take no
    # resource ARN.
    sid    = "ConfigRecorderAndDelivery"
    effect = "Allow"
    actions = [
      "config:PutConfigurationRecorder", "config:StartConfigurationRecorder",
      "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
      "config:PutDeliveryChannel", "config:DescribeDeliveryChannels",
    ]
    resources = ["*"]
  }
  statement {
    # The recorder runs as Config's own service-linked role, passed to Config only.
    sid       = "PassConfigServiceLinkedRole"
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["config.amazonaws.com"]
    }
  }
  statement {
    # Security Hub CSPM: turn on the hub and subscribe a standard, never disable
    # or unsubscribe.
    sid    = "SecurityHubEnable"
    effect = "Allow"
    actions = [
      "securityhub:EnableSecurityHub", "securityhub:DescribeHub",
      "securityhub:BatchEnableStandards", "securityhub:GetEnabledStandards",
      "securityhub:TagResource", "securityhub:UntagResource", "securityhub:ListTagsForResource",
    ]
    resources = ["arn:aws:securityhub:${var.aws_region}:${data.aws_caller_identity.current.account_id}:hub/default"]
  }
  statement {
    sid       = "SecurityHubDescribeStandards"
    effect    = "Allow"
    actions   = ["securityhub:DescribeStandards"]
    resources = ["*"]
  }
  statement {
    # GuardDuty: create and read the detector, never update (which can disable)
    # or delete it.
    sid       = "GuardDutyCreate"
    effect    = "Allow"
    actions   = ["guardduty:CreateDetector", "guardduty:ListDetectors"]
    resources = ["*"]
  }
  statement {
    sid    = "GuardDutyReadAndTagDetector"
    effect = "Allow"
    actions = [
      "guardduty:GetDetector",
      "guardduty:TagResource", "guardduty:UntagResource", "guardduty:ListTagsForResource",
    ]
    resources = ["arn:aws:guardduty:${var.aws_region}:${data.aws_caller_identity.current.account_id}:detector/*"]
  }
  # Read the findings the deploy's detection gate (G7) and VDR build take in,
  # as the nightly role does (evidence-nightly.tf): Security Hub's control
  # findings, scoped to the hub; GuardDuty's findings, which name no resource
  # type in the service authorization reference and so cannot be scoped.
  # Read only: neither can change, suppress or archive a finding.
  statement {
    sid       = "ReadSecurityHubFindings"
    effect    = "Allow"
    actions   = ["securityhub:GetFindings"]
    resources = ["arn:aws:securityhub:${var.aws_region}:${data.aws_caller_identity.current.account_id}:hub/default"]
  }
  statement {
    sid       = "ReadGuardDutyFindings"
    effect    = "Allow"
    actions   = ["guardduty:ListFindings", "guardduty:GetFindings"]
    resources = ["*"]
  }
  statement {
    # Each service creates its own AWS-managed role the first time it is turned on.
    sid       = "ServiceLinkedRolesForTheseServicesOnly"
    effect    = "Allow"
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values = [
        # Config's role is created by this stack (aws_iam_service_linked_role.config).
        "access-analyzer.amazonaws.com", "inspector2.amazonaws.com",
        "securityhub.amazonaws.com", "guardduty.amazonaws.com",
      ]
    }
  }
}

# AWS Config's service-linked role, which the recorder in
# infrastructure/security-services.tf runs as. AWS defines its permissions and
# only Config can assume it. Created here, by the operator, so the deploy role
# needs no read on it (operator decision, 2026-11-21).
resource "aws_iam_service_linked_role" "config" {
  aws_service_name = "config.amazonaws.com"
}

# A customer-managed policy, not an inline one: a role's inline policies share
# one 10,240-byte limit, and the deploy role's had reached it (2026-12-01). A
# managed policy has its own 6,144-byte limit. Same document, same grant.
resource "aws_iam_policy" "security_services_management" {
  # checkov:skip=CKV_AWS_356:Account-level Inspector, Config and GuardDuty create/list calls cannot be resource-scoped; no delete, stop or disable action. Documented exception.
  name        = "${local.domain_dashed}-deploy-security-services"
  description = "Deploy role: turn on and read the AWS security services and their findings; never turn one off."
  policy      = data.aws_iam_policy_document.security_services_management.json
  tags        = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "${local.domain_dashed}-deploy-security-services" })
}

resource "aws_iam_role_policy_attachment" "security_services_management" {
  role       = aws_iam_role.deploy.name
  policy_arn = aws_iam_policy.security_services_management.arn
}

output "github_actions_role_arn" {
  value       = aws_iam_role.deploy.arn
  description = "Set as the workflow's aws-actions/configure-aws-credentials role-to-assume."
}

output "oidc_provider_arn" {
  value = aws_iam_openid_connect_provider.github.arn
}

# =============================================================================
# ACCOUNT IAM HYGIENE  (Prowler 2026-06-22 triage; AWS FSBP / FedRAMP best practice)
# =============================================================================
# Applied LIVE during the Prowler triage; codified here for repeatability. These
# are account-level governance, so they live in bootstrap (operator-applied), not
# the CI deploy. They already exist live — IMPORT before the next apply (else
# EntityAlreadyExists), see README / PR body for the exact `terraform import` ids.

# AWS Foundational Security Best Practices password policy (AC-2(1), IA-5(1);
# clears the Prowler iam_password_policy_* findings).
resource "aws_iam_account_password_policy" "fsbp" {
  minimum_password_length        = 14
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

# Operators group. IAM best practice attaches policies to a group, not directly to
# a user (AC-2(1)/AC-6; clears Prowler iam_policy_attached_only_to_group_or_roles).
# The group's standing access is read-only: every write the operator makes goes
# through the operator-admin role below, assumed with MFA for at most an hour
# (AC-6, AC-6(2); docs/runbooks/operator-elevation.md). The *FullAccess managed
# policies the group used to carry were removed on that change (SCN-2026-026).
resource "aws_iam_group" "operators" {
  name = "operators"
}

locals {
  operators_managed_policy_arns = [
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/SteampipeS3ReadOnly",
  ]
}

resource "aws_iam_group_policy_attachment" "operators" {
  for_each   = toset(local.operators_managed_policy_arns)
  group      = aws_iam_group.operators.name
  policy_arn = each.value
}

# What the operator reads day to day, and the operator-admin session reads while
# it applies this stack: the services the removed *FullAccess policies covered,
# read verbs only, plus the site bucket and the account guardrails. Reads of
# account-wide listings have no resource ARN.
data "aws_iam_policy_document" "operator_read" {
  # checkov:skip=CKV_AWS_356:Get/List/Describe only, no write; account-wide listings have no resource ARN, so Resource "*" is required by AWS. The site-bucket reads are ARN-scoped.
  statement {
    sid    = "ServiceReads"
    effect = "Allow"
    actions = [
      "cloudfront:Get*", "cloudfront:List*", "cloudfront:Describe*",
      "route53:Get*", "route53:List*",
      "acm:Describe*", "acm:List*", "acm:GetCertificate",
      "iam:Get*", "iam:List*", "iam:SimulatePrincipalPolicy",
      "iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails",
      "events:Describe*", "events:List*",
      "lambda:Get*", "lambda:List*",
      "s3:GetAccountPublicAccessBlock", "ec2:GetEbsEncryptionByDefault",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "SiteBucketRead"
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucket*", "s3:GetObject"]
    resources = ["arn:aws:s3:::${var.domain_name}", "arn:aws:s3:::${var.domain_name}/*"]
  }
}

resource "aws_iam_group_policy" "operators_read" {
  # checkov:skip=CKV_AWS_355:Get/List/Describe only; account-wide listings have no resource ARN, so Resource "*" is required by AWS.
  name   = "operator-read"
  group  = aws_iam_group.operators.name
  policy = data.aws_iam_policy_document.operator_read.json
}

# The operator's way to write: assume operator-admin. Its trust policy requires
# MFA, so standing access keys alone cannot.
resource "aws_iam_group_policy" "operators_assume_admin" {
  name  = "assume-operator-admin"
  group = aws_iam_group.operators.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "AssumeOperatorAdmin"
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = aws_iam_role.operator_admin.arn
    }]
  })
}

# Local plans of either stack read their state and take the lock. Lock items
# are lock metadata only; changing the bucket or table is operator-admin's.
resource "aws_iam_group_policy" "operators_state_read" {
  name  = "state-read"
  group = aws_iam_group.operators.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StateRead"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetObject"]
        Resource = [aws_s3_bucket.tfstate.arn, "${aws_s3_bucket.tfstate.arn}/${local.tfstate_key}", "${aws_s3_bucket.tfstate.arn}/${local.bootstrap_tfstate_key}"]
      },
      {
        Sid      = "StateLockItems"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:DescribeTable"]
        Resource = aws_dynamodb_table.tflock.arn
      },
    ]
  })
}

# -----------------------------------------------------------------------------
# operator-admin: the operator's only write path
# -----------------------------------------------------------------------------
# Only the operator's user may assume it, only with MFA used within the hour,
# and a session lasts at most an hour. It holds what applying this stack needs,
# scoped to this stack's resources wherever IAM allows. It is still IAM
# administration of the trust root: an inline policy it writes on a CI role can
# grant anything (DEC-026). What changes is that no standing credential can.
data "aws_iam_policy_document" "operator_admin_trust" {
  statement {
    sid     = "OperatorWithMfa"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.operator.arn]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
}

resource "aws_iam_role" "operator_admin" {
  name                 = "operator-admin"
  description          = "The operator's MFA-gated write path for the bootstrap stack (SCN-2026-026)."
  assume_role_policy   = data.aws_iam_policy_document.operator_admin_trust.json
  max_session_duration = 3600
  tags                 = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "operator-admin" })
}

locals {
  iam_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}"
  # Every role this stack manages, by name, so a role being created is covered.
  bootstrap_role_arns = [
    "${local.iam_arn}:role/github-actions-deploy-oidc",
    "${local.iam_arn}:role/github-actions-plan-oidc",
    "${local.iam_arn}:role/github-actions-evidence-nightly-oidc",
    "${local.iam_arn}:role/github-actions-publish-oidc",
    "${local.iam_arn}:role/operator-admin",
  ]
  bootstrap_group_arns = [aws_iam_group.operators.arn, aws_iam_group.read_only.arn, aws_iam_group.corroboration.arn]
  bootstrap_user_arns  = [aws_iam_user.operator.arn, aws_iam_user.read_only.arn, aws_iam_user.corroboration_collector.arn]
  # The only managed policies operator-admin may attach: those this stack attaches.
  attachable_policy_arns = concat(
    ["arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/SecurityAudit", "${local.iam_arn}:policy/SteampipeS3ReadOnly"],
    [for n in var.legacy_deploy_policy_names : "${local.iam_arn}:policy/${n}"],
    [aws_iam_policy.security_services_management.arn],
  )
  cloudfront_arn = "arn:aws:cloudfront::${data.aws_caller_identity.current.account_id}"
}

data "aws_iam_policy_document" "operator_admin_write" {
  statement {
    sid    = "BootstrapRoles"
    effect = "Allow"
    actions = [
      "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateRoleDescription",
      "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole",
      "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DetachRolePolicy",
    ]
    resources = local.bootstrap_role_arns
  }
  statement {
    sid    = "BootstrapGroups"
    effect = "Allow"
    actions = [
      "iam:CreateGroup", "iam:DeleteGroup", "iam:PutGroupPolicy", "iam:DeleteGroupPolicy",
      "iam:DetachGroupPolicy", "iam:AddUserToGroup", "iam:RemoveUserFromGroup",
    ]
    resources = local.bootstrap_group_arns
  }
  statement {
    sid       = "AttachOnlyThisStacksPolicies"
    effect    = "Allow"
    actions   = ["iam:AttachRolePolicy", "iam:AttachGroupPolicy"]
    resources = concat(local.bootstrap_role_arns, local.bootstrap_group_arns)
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = local.attachable_policy_arns
    }
  }
  statement {
    # Users and their access keys; no console password can be created (DEC-042).
    sid    = "BootstrapUsers"
    effect = "Allow"
    actions = [
      "iam:CreateUser", "iam:DeleteUser", "iam:TagUser", "iam:UntagUser",
      "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:DeleteAccessKey", "iam:DeleteLoginProfile",
    ]
    resources = local.bootstrap_user_arns
  }
  statement {
    sid    = "BootstrapManagedPolicy"
    effect = "Allow"
    actions = [
      "iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
      "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
    ]
    resources = ["${local.iam_arn}:policy/${local.domain_dashed}-*"]
  }
  statement {
    sid    = "GitHubOidcProvider"
    effect = "Allow"
    actions = [
      "iam:CreateOpenIDConnectProvider", "iam:DeleteOpenIDConnectProvider",
      "iam:UpdateOpenIDConnectProviderThumbprint", "iam:AddClientIDToOpenIDConnectProvider",
      "iam:RemoveClientIDFromOpenIDConnectProvider", "iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider",
    ]
    resources = ["${local.iam_arn}:oidc-provider/token.actions.githubusercontent.com"]
  }
  statement {
    sid       = "ConfigServiceLinkedRole"
    effect    = "Allow"
    actions   = ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:GetServiceLinkedRoleDeletionStatus"]
    resources = ["${local.iam_arn}:role/aws-service-role/config.amazonaws.com/*"]
    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values   = ["config.amazonaws.com"]
    }
  }
  statement {
    # Account password policy: no resource ARN. Setting it only; never deleting it.
    sid       = "PasswordPolicy"
    effect    = "Allow"
    actions   = ["iam:UpdateAccountPasswordPolicy"]
    resources = ["*"]
  }
  statement {
    sid       = "Distribution"
    effect    = "Allow"
    actions   = ["cloudfront:UpdateDistribution", "cloudfront:CreateInvalidation", "cloudfront:TagResource", "cloudfront:UntagResource"]
    resources = [aws_cloudfront_distribution.website.arn]
  }
  statement {
    sid    = "EdgeFunctionAndPolicies"
    effect = "Allow"
    actions = [
      "cloudfront:CreateFunction", "cloudfront:UpdateFunction", "cloudfront:PublishFunction", "cloudfront:DeleteFunction",
      "cloudfront:CreateOriginAccessControl", "cloudfront:UpdateOriginAccessControl", "cloudfront:DeleteOriginAccessControl",
      "cloudfront:CreateResponseHeadersPolicy", "cloudfront:UpdateResponseHeadersPolicy", "cloudfront:DeleteResponseHeadersPolicy",
    ]
    resources = [
      "${local.cloudfront_arn}:function/${aws_cloudfront_function.directory_index.name}",
      "${local.cloudfront_arn}:origin-access-control/*",
      "${local.cloudfront_arn}:response-headers-policy/*",
    ]
  }
}

resource "aws_iam_role_policy" "operator_admin_read" {
  # checkov:skip=CKV_AWS_355:Get/List/Describe only; account-wide listings have no resource ARN, so Resource "*" is required by AWS.
  name   = "operator-read"
  role   = aws_iam_role.operator_admin.id
  policy = data.aws_iam_policy_document.operator_read.json
}

resource "aws_iam_role_policy" "operator_admin_assessment_read" {
  # checkov:skip=CKV_AWS_355:The group's assessment reads, unchanged; account-level List/Describe/Get have no resource ARN.
  # checkov:skip=CKV_AWS_287:Metadata-only reads (no GetSecretValue, no credential retrieval), as on the group.
  name   = "assessment-readonly-2026-06"
  role   = aws_iam_role.operator_admin.id
  policy = aws_iam_group_policy.operators_assessment_readonly.policy
}

resource "aws_iam_role_policy" "operator_admin_write" {
  # checkov:skip=CKV_AWS_355:The one Resource "*" statement is iam:UpdateAccountPasswordPolicy, which has no resource ARN.
  # checkov:skip=CKV_AWS_290:The one unconstrained write is iam:UpdateAccountPasswordPolicy, which has no resource ARN; every other write is scoped to this stack's resources.
  name   = "bootstrap-write"
  role   = aws_iam_role.operator_admin.id
  policy = data.aws_iam_policy_document.operator_admin_write.json
}

# Locking the audit log. Deliberately without s3:BypassGovernanceRetention. The root
# user can still delete a locked log early, and so can this role if it first grants
# itself that action, which it can because it manages its own policies (DEC-026).
resource "aws_iam_role_policy" "operator_admin_audit_log_lock" {
  name = "audit-log-lock"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "SetAuditLogLock"
      Effect   = "Allow"
      Action   = ["s3:GetBucketObjectLockConfiguration", "s3:PutBucketObjectLockConfiguration"]
      Resource = "arn:aws:s3:::${local.domain_dashed}-cloudtrail"
    }]
  })
}

# Each CloudTrail log file is locked against deletion as it arrives (DEC-048). It
# is here and not in infrastructure/cloudtrail.tf because the deploy role must not
# be able to shorten it. The lock covers files delivered after it is turned on.
resource "aws_s3_bucket_object_lock_configuration" "cloudtrail" {
  bucket = "${local.domain_dashed}-cloudtrail"
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 365
    }
  }

  depends_on = [aws_iam_role_policy.operator_admin_audit_log_lock]
}

# The two former user-inline policies, relocated to the group (same documents).
resource "aws_iam_group_policy" "operators_assessment_readonly" {
  # checkov:skip=CKV_AWS_355:Read-only assessment policy — account-level List/Describe/Get
  # operations cannot be resource-scoped and require Resource:* by AWS design.
  # checkov:skip=CKV_AWS_287:Metadata-only reads (no GetSecretValue, no credential retrieval);
  # the policy cannot expose credential material. Risk-accepted.
  name  = "assessment-readonly-2026-06"
  group = aws_iam_group.operators.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AssessmentReadOnly"
      Effect = "Allow"
      Action = [
        "apigateway:GET",
        "secretsmanager:ListSecrets", "secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy",
        "cognito-idp:List*", "cognito-idp:Describe*", "cognito-idp:Get*",
        "kms:List*", "kms:Describe*", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus",
        "sqs:ListQueues", "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:ListQueueTags",
        "signer:ListSigningProfiles", "signer:GetSigningProfile", "signer:ListSigningJobs", "signer:DescribeSigningJob",
        "bedrock:ListFoundationModels", "bedrock:GetFoundationModel", "bedrock:GetFoundationModelAvailability",
        "bedrock:ListFoundationModelAgreementOffers", "bedrock:GetUseCaseForModelAccess",
        "resource-explorer-2:ListIndexes", "resource-explorer-2:Search", "resource-explorer-2:ListViews", "resource-explorer-2:GetView",
        # Whether the AWS security services are on, and their findings (read only;
        # none of these can enable, disable or change a service). Added 2026-11-19,
        # operator-approved, before they become pipeline evidence.
        "access-analyzer:ListAnalyzers", "access-analyzer:GetAnalyzer", "access-analyzer:ListFindings",
        "securityhub:DescribeHub", "securityhub:GetEnabledStandards", "securityhub:GetFindings",
        "inspector2:BatchGetAccountStatus", "inspector2:ListCoverage", "inspector2:ListFindings",
        "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
        "config:DescribeConfigRules", "config:DescribeComplianceByConfigRule",
        "guardduty:ListDetectors", "guardduty:GetDetector", "guardduty:ListFindings", "guardduty:GetFindings"
      ]
      Resource = "*"
    }]
  })
}

# Operators manage their own paging for the evidence SLA watchdog, through
# operator-admin
# (infrastructure/watchdog.tf; docs/runbooks/evidence-sla-alarm.md): subscribe
# an address to the alert topic, confirm it works by forcing an alarm, and
# silence alarm actions during planned work. Scoped to that one topic and those
# alarms. No sns:Publish (only the alarms page) and no alarm create/delete (that
# is the deploy role's job, through Terraform).
resource "aws_iam_role_policy" "operators_evidence_alerts" {
  name = "evidence-alerts-operator"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ManageOwnAlertSubscription"
        Effect = "Allow"
        Action = [
          "sns:Subscribe", "sns:Unsubscribe", "sns:GetTopicAttributes",
          "sns:ListSubscriptionsByTopic", "sns:GetSubscriptionAttributes",
        ]
        Resource = "arn:aws:sns:${var.aws_region}:${data.aws_caller_identity.current.account_id}:${local.domain_dashed}-evidence-alerts"
      },
      {
        Sid    = "TestAndSilenceEvidenceAlarms"
        Effect = "Allow"
        Action = [
          "cloudwatch:SetAlarmState", "cloudwatch:DisableAlarmActions",
          "cloudwatch:EnableAlarmActions", "cloudwatch:DescribeAlarms",
        ]
        Resource = "arn:aws:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${local.domain_dashed}-evidence-watchdog-*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "operators_s3_bucket" {
  # checkov:skip=CKV_AWS_355:The ListAllMyBuckets/GetBucketLocation statement requires
  # Resource:* by AWS design; the s3:* grant is scoped to the single site bucket. Risk-accepted.
  name = "s3-bucket-policy"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:*"]
        Resource = ["arn:aws:s3:::${var.domain_name}", "arn:aws:s3:::${var.domain_name}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:ListAllMyBuckets", "s3:GetBucketLocation"]
        Resource = "*"
      }
    ]
  })
}

# State backend access for the operator: the third former user-inline policy
# (tfstate-bootstrap), relocated to the group and scoped down, then moved to
# operator-admin (SCN-2026-026); the group keeps state-read for local plans.
# The hand-made original granted s3:* on the whole state bucket and the lock
# table's management actions, but none of the lock-ITEM actions, which only
# mattered once this stack's own state moved to the backend (backend.tf).
resource "aws_iam_role_policy" "operators_state_backend" {
  name = "state-backend"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Managing the state bucket itself (versioning, encryption, public-access
        # block, lifecycle, policy, tags) when this stack is applied.
        Sid      = "StateBucketManagement"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucket*", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetAccelerateConfiguration", "s3:GetReplicationConfiguration", "s3:PutBucket*", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration"]
        Resource = aws_s3_bucket.tfstate.arn
      },
      {
        # Both stacks' state objects: this stack's, and the per-deploy stack's for
        # the operator's local plans.
        Sid    = "StateObjects"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.tfstate.arn}/${local.tfstate_key}",
          "${aws_s3_bucket.tfstate.arn}/${local.bootstrap_tfstate_key}",
        ]
      },
      {
        # Taking and releasing the state lock, and managing the lock table.
        Sid    = "StateLock"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem",
          "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups", "dynamodb:UpdateContinuousBackups",
          # Table settings such as deletion protection (Security Hub DynamoDB.6).
          "dynamodb:UpdateTable",
          "dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource", "dynamodb:TagResource", "dynamodb:UntagResource",
        ]
        Resource = aws_dynamodb_table.tflock.arn
      },
    ]
  })
}

# Account-level guardrails (account-settings.tf): the operator applies this
# stack, so the operator needs to read and turn on these account-wide settings.
# Turning them off is not granted: that is a change to make deliberately, with
# a policy change first. Neither action supports a resource ARN, so Resource is
# "*" by AWS design; the actions are named one by one.
resource "aws_iam_role_policy" "operators_account_guardrails" {
  # checkov:skip=CKV_AWS_355:Account-level settings have no resource ARN; Resource "*" is required by AWS and the four actions are named explicitly.
  name = "account-guardrails"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AccountGuardrails"
      Effect = "Allow"
      Action = [
        "s3:GetAccountPublicAccessBlock", "s3:PutAccountPublicAccessBlock",
        "ec2:GetEbsEncryptionByDefault", "ec2:EnableEbsEncryptionByDefault",
      ]
      Resource = "*"
    }]
  })
}

# CloudFront access-log delivery (cloudfront.tf, SCN-2026-013): the operator
# applies this stack, so the operator creates and manages the delivery source,
# destination and delivery. Scoped to log-delivery sources, destinations and
# deliveries in us-east-1, where the calls must be made; not to this stack's two
# names, so the operator can also remove ones made outside Terraform (the console
# made a set on 2026-06-18 that blocked these). The vended-log actions, the Describe
# calls and the bucket-policy pair are what AWS documents for delivering logs to
# S3; the bucket-policy pair is limited to the logs bucket, whose policy already
# allows the delivery service.
resource "aws_iam_role_policy" "operators_log_delivery" {
  name = "cloudfront-log-delivery"
  role = aws_iam_role.operator_admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CloudFrontLogDeliveryResources"
        Effect = "Allow"
        Action = [
          "logs:PutDeliverySource", "logs:GetDeliverySource", "logs:DeleteDeliverySource",
          "logs:PutDeliveryDestination", "logs:GetDeliveryDestination", "logs:DeleteDeliveryDestination",
          "logs:GetDeliveryDestinationPolicy",
          "logs:CreateDelivery", "logs:GetDelivery", "logs:DeleteDelivery", "logs:UpdateDeliveryConfiguration",
          "logs:ListTagsForResource",
        ]
        Resource = [
          "arn:aws:logs:us-east-1:${data.aws_caller_identity.current.account_id}:delivery-source:*",
          "arn:aws:logs:us-east-1:${data.aws_caller_identity.current.account_id}:delivery-destination:*",
          "arn:aws:logs:us-east-1:${data.aws_caller_identity.current.account_id}:delivery:*",
        ]
      },
      {
        Sid    = "VendedLogDelivery"
        Effect = "Allow"
        Action = [
          "logs:DescribeDeliverySources", "logs:DescribeDeliveryDestinations", "logs:DescribeDeliveries",
          "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
          "logs:DeleteLogDelivery", "logs:ListLogDeliveries",
        ]
        Resource = "*"
      },
      {
        Sid      = "LogsBucketPolicy"
        Effect   = "Allow"
        Action   = ["s3:GetBucketPolicy", "s3:PutBucketPolicy"]
        Resource = "arn:aws:s3:::${local.domain_dashed}-logs"
      },
    ]
  })
}

variable "operator_user_name" {
  type        = string
  default     = "saydlette-dev"
  description = "The human operator's IAM user, made a member of the operators group."
}

resource "aws_iam_user_group_membership" "operator" {
  user   = aws_iam_user.operator.name
  groups = [aws_iam_group.operators.name]
}

# =============================================================================
# READ-ONLY ACCESS
# =============================================================================
# A reusable group granting full read visibility but no write, no execute, and
# no ability to read secret VALUES or decrypt CMK-encrypted data. Add any IAM
# user to this group to grant read-only access; no user identities are declared
# here. Permissions live on the group, not on users (AC-2(1)/AC-6; clears Prowler
# iam_policy_attached_only_to_group_or_roles), as with operators.
# =============================================================================
resource "aws_iam_group" "read_only" {
  name = "read-only"
}

# AWS-managed ReadOnlyAccess: every Get/List/Describe across services; no write,
# no invoke/execute. This is the "see all the info, change nothing" baseline.
resource "aws_iam_group_policy_attachment" "read_only" {
  group      = aws_iam_group.read_only.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# Carve-outs from ReadOnlyAccess (a Deny always overrides the managed Allow):
# read-only members may see that the secret and KMS keys exist, but cannot read
# the Anthropic API key's value or decrypt any CMK-encrypted data (Lambda env,
# encrypted log content, signed-blob plaintext, etc.).
resource "aws_iam_group_policy" "read_only_deny_sensitive" {
  # checkov:skip=CKV_AWS_355:A Deny on Resource:* is the intended blast radius —
  # it must cover every secret/key in the account, not a scoped subset.
  name  = "deny-secret-values-and-decrypt"
  group = aws_iam_group.read_only.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "DenySecretValuesAndDecrypt"
      Effect   = "Deny"
      Action   = ["secretsmanager:GetSecretValue", "kms:Decrypt"]
      Resource = "*"
      }, {
      # Terraform state can hold secret values (DEC-029, DEC-044).
      Sid      = "DenyTerraformState"
      Effect   = "Deny"
      Action   = ["s3:GetObject", "s3:GetObjectVersion"]
      Resource = "${aws_s3_bucket.tfstate.arn}/*"
    }]
  })
}
