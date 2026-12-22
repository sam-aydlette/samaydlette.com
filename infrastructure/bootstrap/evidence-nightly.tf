# =============================================================================
# BOOTSTRAP: GitHub OIDC role for the unattended nightly evidence refresh
# =============================================================================
# Operator-applied (not CI), like everything else in this stack.
#
# WHY A SECOND ROLE AT ALL. The published compliance reporting has to be under
# 24 hours old, and the deploy role cannot do that job: the deploy job is bound
# to the `prod` GitHub Environment behind a human reviewer, precisely because it
# runs `terraform apply` over the whole stack. Something has to be able to
# refresh the vulnerability report while nobody is awake.
#
# THE TRADE THIS ENCODES. `.github/workflows/evidence-nightly.yml` runs in a
# GitHub Environment with NO required reviewer — an unattended production write.
# What makes that acceptable is the size of it: this role replaces "unattended
# `terraform apply` over every resource in the account" with "unattended
# PutObject under one S3 key prefix". It cannot apply Terraform (it has no
# Terraform state access and no resource-mutating permission of any kind), it
# cannot sync the website, and it cannot write a single object outside
# `.well-known/vdr-*`, `.well-known/ksi-metrics*` and the two package manifest
# keys. Everything else it can do is read-only.
#
# The scope below is the whole permission set, and it is short on purpose. If a
# future change to the nightly workflow needs a permission that is not here,
# that is a signal to re-examine whether the work belongs on the unattended path
# at all — not to widen this policy.
# =============================================================================

variable "evidence_nightly_environment" {
  type        = string
  description = "GitHub Environment the nightly evidence refresh runs in. Deliberately has no required reviewer; the role it grants is scoped to a single S3 prefix."
  default     = "evidence-nightly"
}

# -----------------------------------------------------------------------------
# TRUST: this repository, this GitHub Environment, nothing else
# -----------------------------------------------------------------------------
# Narrower than the deploy role's trust policy, which also admits main-branch
# refs and pull requests. This one admits exactly one subject: a job running in
# the evidence-nightly environment. A pull request cannot assume it, and neither
# can a workflow that forgets to declare the environment.
data "aws_iam_policy_document" "evidence_nightly_trust" {
  statement {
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
      values   = ["repo:${var.github_repo}:environment:${var.evidence_nightly_environment}"]
    }

    # Only the nightly workflow as merged to main (its schedule and workflow_run
    # triggers run on main). Another workflow that declared the
    # evidence-nightly environment, which has no reviewer, is refused.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${var.github_repo}/.github/workflows/evidence-nightly.yml@refs/heads/main"]
    }
  }

  # The nightly's publish job once it moves to trust-publish.yml (SCN-2026-070,
  # phase 11b): same environment, same permissions, only when the nightly calls it.
  statement {
    sid     = "CalledTrustPublish"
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
      values   = ["repo:${var.github_repo}:environment:${var.evidence_nightly_environment}"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository_id"
      values   = [var.github_repository_id]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${var.github_repo}/.github/workflows/trust-publish.yml@refs/heads/main"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:workflow"
      values   = [var.evidence_nightly_workflow_name]
    }
  }
}

resource "aws_iam_role" "evidence_nightly" {
  name                 = "github-actions-evidence-nightly-oidc"
  description          = "Unattended nightly VDR and KSI metrics refresh. PutObject under .well-known/vdr-*, .well-known/ksi-metrics* and the package manifest, plus read-only reconciliation reads. No Terraform, no website sync."
  assume_role_policy   = data.aws_iam_policy_document.evidence_nightly_trust.json
  max_session_duration = 3600

  tags = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "github-actions-evidence-nightly-oidc" })
}

# -----------------------------------------------------------------------------
# WRITE: two prefixes and two exact keys, and nothing else in the bucket
# -----------------------------------------------------------------------------
# The published set the nightly refreshes is vdr-report.json, vdr-report.bundle,
# vdr-report.md, vdr-trend.json and vdr-trend.bundle. The resource pattern is
# the prefix rather than five literal keys so that adding a vdr-* artifact does
# not need an IAM change, while the KSI signal, the OSCAL SSP and POA&M, the
# IIW, the provenance attestations and every byte of website
# content stay out of reach.
#
# The second prefix, ksi-metrics*, is the daily KSI metric history
# (SDR-CSX-KMT): ksi-metrics.json and its signature bundle. FedRAMP 20x Class C
# needs a point for every day, and only this unattended path runs every day.
# The nightly decides each KSI's status with the same evaluator the deploy uses
# (scripts/_ksi_methods.py, policies/compliance/ksi.rego) and appends one point;
# the SDR itself stays on the reviewed deploy path. Approved by the operator,
# 2026-11-19.
#
# The two exact keys are the package manifest (SCN-2026-070, phase 11a): one
# signed index of every package artifact's sha256. The nightly republishes six
# of those artifacts, so it refreshes their entries and carries the rest
# forward from the published manifest, after verifying its signature; without
# this the served manifest would name stale bytes between deploys. Exact keys,
# not a prefix, so no other object becomes writable. Approved by the operator,
# 2026-12-21.
#
# No s3:DeleteObject: an unattended job should never be able to unpublish
# evidence. No s3:GetObject either — the workflow verifies its own publish by
# fetching the public URL through CloudFront, which is both a stronger check
# (it proves what a third party would actually receive) and one less grant.
# The bucket default-encrypts with SSE-S3, so no KMS permission is involved.
data "aws_iam_policy_document" "evidence_nightly_publish" {
  statement {
    sid     = "PublishNightlyEvidenceOnly"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "arn:aws:s3:::${var.domain_name}/.well-known/vdr-*",
      "arn:aws:s3:::${var.domain_name}/.well-known/ksi-metrics*",
      "arn:aws:s3:::${var.domain_name}/.well-known/package-manifest.json",
      "arn:aws:s3:::${var.domain_name}/.well-known/package-manifest.bundle",
    ]
  }
}

resource "aws_iam_role_policy" "evidence_nightly_publish" {
  name   = "evidence-nightly-publish"
  role   = aws_iam_role.evidence_nightly.id
  policy = data.aws_iam_policy_document.evidence_nightly_publish.json
}

# -----------------------------------------------------------------------------
# CDN: invalidate the paths it just wrote
# -----------------------------------------------------------------------------
# CreateInvalidation only. Deliberately not GetInvalidation: the workflow polls
# the public edge for the bytes it published instead of asking the CDN control
# plane whether it believes it has finished, which needs no permission and
# verifies the thing that actually matters.
data "aws_iam_policy_document" "evidence_nightly_cdn" {
  statement {
    sid       = "InvalidateRefreshedPaths"
    effect    = "Allow"
    actions   = ["cloudfront:CreateInvalidation"]
    resources = [aws_cloudfront_distribution.website.arn]
  }
}

resource "aws_iam_role_policy" "evidence_nightly_cdn" {
  name   = "evidence-nightly-cdn"
  role   = aws_iam_role.evidence_nightly.id
  policy = data.aws_iam_policy_document.evidence_nightly_cdn.json
}

# -----------------------------------------------------------------------------
# READ: exactly what the reconciliation gate's --live sweep calls
# -----------------------------------------------------------------------------
# Invariant (a) enumerates live in-boundary resources and fails if any is absent
# from the canonical inventory; invariant (i) reads their tags and fails if the
# values disagree with the inventory's classification. Both are read-only and
# metadata-only — no secretsmanager:GetSecretValue, no object reads, no writes.
#
# This mirrors the deploy role's reconcile-gate-readonly policy action for
# action. It must stay in step with enumerate_live_arns() and
# enumerate_live_tags() in scripts/reconcile.py: the gate raises on any CLI
# failure rather than treating a denied call as "no drift", so a missing grant
# fails the nightly closed rather than silently weakening the check. The one
# exception is tag:GetResources, which the gate degrades on with a loud warning.
data "aws_iam_policy_document" "evidence_nightly_reconcile_reads" {
  # checkov:skip=CKV_AWS_356:Read-only account-enumeration actions (List*/Describe*/apigateway:GET) cannot be resource-scoped; the Action list is explicit and read-only, no write or admin. Same documented exception as the deploy role's reconcile-gate-readonly policy.
  statement {
    sid    = "ReconciliationGateReads"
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
      "iam:ListUsers",
      "tag:GetResources",
    ]
    # Resource "*" is required: these are account-wide enumeration actions that
    # do not support resource-level scoping. The Action list is explicit and
    # read-only — no wildcard action, no write, no admin.
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "evidence_nightly_reconcile_reads" {
  # checkov:skip=CKV_AWS_356:Read-only account-enumeration actions cannot be resource-scoped; explicit read-only Action list, no write or admin. Documented false positive.
  name   = "evidence-nightly-reconcile-readonly"
  role   = aws_iam_role.evidence_nightly.id
  policy = data.aws_iam_policy_document.evidence_nightly_reconcile_reads.json
}

# Findings from the AWS security services (infrastructure/security-services.tf)
# for the daily VDR: the nightly fetches them as detection feeds
# (scripts/fetch-aws-feeds.sh), so a newly reported finding reaches the
# published VDR within a day, as the scanner feeds already do. Read only: it
# checks each service is on and covering the Lambdas before trusting an empty
# result, and reads findings. It cannot create, change, archive or disable
# anything. Approved by the operator, 2026-11-19 (Access Analyzer, Inspector)
# and 2026-11-22 (Security Hub CSPM, GuardDuty).
data "aws_iam_policy_document" "evidence_nightly_security_findings" {
  # checkov:skip=CKV_AWS_356:The inspector2 calls BatchGetAccountStatus/ListCoverage/ListFindings and guardduty ListDetectors/ListFindings/GetFindings do not support resource-level scoping; the analyzer, hub and detector reads are ARN-scoped and every action is read-only. Documented exception.
  statement {
    sid    = "ReadExternalAccessFindings"
    effect = "Allow"
    # The ListFindingsV2 API call is authorized by this older action name.
    actions   = ["access-analyzer:GetAnalyzer", "access-analyzer:ListFindings"]
    resources = ["arn:aws:access-analyzer:${var.aws_region}:${data.aws_caller_identity.current.account_id}:analyzer/${local.domain_dashed}-external-access"]
  }
  statement {
    sid    = "ReadInspectorFindings"
    effect = "Allow"
    actions = [
      "inspector2:BatchGetAccountStatus", "inspector2:ListCoverage", "inspector2:ListFindings",
    ]
    resources = ["*"]
  }
  # Security Hub CSPM: the hub, its enabled standards (the NIST SP 800-53 Rev. 5
  # subscription must be READY before an empty result counts) and its control
  # findings. All three are scoped to the hub resource.
  statement {
    sid       = "ReadSecurityHubFindings"
    effect    = "Allow"
    actions   = ["securityhub:DescribeHub", "securityhub:GetEnabledStandards", "securityhub:GetFindings"]
    resources = ["arn:aws:securityhub:${var.aws_region}:${data.aws_caller_identity.current.account_id}:hub/default"]
  }
  # GuardDuty: the detector's status, scoped to the account's detectors; listing
  # detectors and reading findings name no resource type in the service
  # authorization reference, so they cannot be scoped.
  statement {
    sid       = "ReadGuardDutyDetector"
    effect    = "Allow"
    actions   = ["guardduty:GetDetector"]
    resources = ["arn:aws:guardduty:${var.aws_region}:${data.aws_caller_identity.current.account_id}:detector/*"]
  }
  statement {
    sid       = "ReadGuardDutyFindings"
    effect    = "Allow"
    actions   = ["guardduty:ListDetectors", "guardduty:ListFindings", "guardduty:GetFindings"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "evidence_nightly_security_findings" {
  # checkov:skip=CKV_AWS_356:Read-only account-level calls that cannot be resource-scoped; explicit read-only Action list. Documented exception.
  name   = "evidence-nightly-security-findings"
  role   = aws_iam_role.evidence_nightly.id
  policy = data.aws_iam_policy_document.evidence_nightly_security_findings.json
}

output "evidence_nightly_role_arn" {
  value       = aws_iam_role.evidence_nightly.arn
  description = "Set as the repository variable AWS_EVIDENCE_NIGHTLY_ROLE_ARN, which evidence-nightly.yml passes to configure-aws-credentials."
}
