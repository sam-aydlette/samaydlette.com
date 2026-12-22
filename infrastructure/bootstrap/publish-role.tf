# =============================================================================
# BOOTSTRAP: GitHub OIDC role for the trust layer's publish job
# =============================================================================
# Operator-applied (not CI), like everything else in this stack.
#
# The deploy splits into three called workflows (SCN-2026-070, phase 11b):
# system-deploy.yml applies the system, package-build.yml builds and signs the
# package with no AWS credentials, and trust-publish.yml verifies the signed
# package and publishes it. This is the role trust-publish.yml holds in a
# deploy. It replaces the full deploy role for that work: it can write the
# published evidence and nothing else.
#
# WHO APPROVES. The publish job names no GitHub Environment, so its run has one
# approval, on the system-deploy job it depends on (operator, 2026-12-21). The
# trust below therefore pins everything the token can prove: the called
# workflow file, the calling workflow, main, and this repository.
# =============================================================================

variable "github_repository_id" {
  type        = string
  description = "GitHub's numeric ID for github_repo. Unlike the name, it is never reused, so a repository recreated under the same name is refused."
  default     = "902935345"
}

variable "deploy_workflow_name" {
  type        = string
  description = "The `name:` of the workflow that calls system-deploy.yml and trust-publish.yml for a deploy (deploy.yml). A token carries the caller's name, not its path; tests/system/test_oidc_workflow_pinning.py keeps the name to that one file."
  default     = "Deploy"
}

variable "evidence_nightly_workflow_name" {
  type        = string
  description = "The `name:` of evidence-nightly.yml, which calls trust-publish.yml with its own narrow role."
  default     = "Evidence Nightly (VDR refresh)"
}

data "aws_iam_policy_document" "publish_trust" {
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

    # A job on main that names no environment.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:ref:refs/heads/main"]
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

    # Only when the deploy calls it. The nightly calls the same workflow and
    # must use its own role, which can write far less.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:workflow"
      values   = [var.deploy_workflow_name]
    }
  }
}

resource "aws_iam_role" "publish" {
  name                 = "github-actions-publish-oidc"
  description          = "Trust-layer publish role: writes the published evidence under .well-known/ in a deploy and invokes the runtime emitter. No Terraform, no website sync, no delete."
  assume_role_policy   = data.aws_iam_policy_document.publish_trust.json
  max_session_duration = 3600

  tags = merge(local.bootstrap_tags, local.bootstrap_cls.identity_secrets_internal, { Name = "github-actions-publish-oidc" })

  # operator-admin may create this role only once its own policy names it.
  depends_on = [aws_iam_role_policy.operator_admin_write]
}

# What the publish job does: upload each listed artifact, check that a
# quarterly report was never published before, read every object back from the
# origin, refresh the CDN and have the runtime emitter re-emit its signal.
data "aws_iam_policy_document" "publish" {
  statement {
    sid       = "PublishEvidence"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["arn:aws:s3:::${var.domain_name}/.well-known/*"]
  }

  # Objects other identities write: the runtime Lambda's signal, key and
  # settings, the nightly's status beacon, and the two files the system deploy
  # writes. A publish that tried to replace one is a bug or an attack.
  statement {
    sid     = "NeverReplaceWhatOthersWrite"
    effect  = "Deny"
    actions = ["s3:PutObject"]
    resources = [for k in [
      "ksi-signal-runtime.json", "runtime-signing-pubkey.pem", "security-settings.json", "vdr-status.*",
      "silk-reeling-auth.json", "security.txt",
    ] : "arn:aws:s3:::${var.domain_name}/.well-known/${k}"]
  }

  statement {
    sid       = "FindIssuedReports"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.domain_name}"]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [".well-known/ocr/*"]
    }
  }

  statement {
    sid       = "RefreshTheCdn"
    effect    = "Allow"
    actions   = ["cloudfront:CreateInvalidation", "cloudfront:GetInvalidation"]
    resources = [aws_cloudfront_distribution.website.arn]
  }

  # The runtime emitter reads the inventory just published and re-emits its
  # signal, so the two describe the same system. That one function, and only a
  # call: the role cannot change its code or settings (operator, 2026-12-22).
  statement {
    sid       = "RefreshTheRuntimeSignal"
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = ["arn:aws:lambda:${var.aws_region}:${data.aws_caller_identity.current.account_id}:function:${local.domain_dashed}-opa-compliance"]
  }
}

resource "aws_iam_role_policy" "publish" {
  name   = "publish-evidence"
  role   = aws_iam_role.publish.id
  policy = data.aws_iam_policy_document.publish.json
}

output "publish_role_arn" {
  description = "Set as the repository variable AWS_PUBLISH_ROLE_ARN, which trust-publish.yml assumes in a deploy."
  value       = aws_iam_role.publish.arn
}
