"""What the deploy role must not be able to do to the audit log and the keys, and
what the read-only group must not read (infrastructure/bootstrap/main.tf, SCN-2026-092)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MAIN = (REPO / "infrastructure" / "bootstrap" / "main.tf").read_text()


def _block(header):
    m = re.search(re.escape(header) + r" \{(.*?)\n\}\n", MAIN, re.S)
    assert m, header
    return m.group(1)


def _actions(text):
    return set(re.findall(r'"([a-z0-9-]+:[A-Za-z0-9*]+)"', text))


def test_the_deploy_role_cannot_silence_or_expire_the_audit_log():
    allowed = _actions(_block('data "aws_iam_policy_document" "cloudtrail_management"'))
    writes = {a for a in allowed if not re.search(r":(Get|List|Describe)", a)}
    assert writes == {"cloudtrail:StartLogging", "cloudtrail:AddTags", "cloudtrail:RemoveTags", "s3:PutBucketTagging"}


def test_the_deploy_role_is_denied_control_of_every_key():
    deny = _block('resource "aws_iam_role_policy" "deploy_guardrails"')
    assert deny.count('Effect = "Deny"') == deny.count('Resource = "*"') == 2 and "Allow" not in deny and "aws_iam_role.deploy.id" in deny
    assert "Condition" not in deny
    assert {"kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:DeleteAlias", "kms:UpdateAlias",
            "kms:Decrypt", "kms:ReEncrypt*"} <= _actions(deny)


def test_the_deploy_role_cannot_grant_permissions():
    deny = _block('resource "aws_iam_role_policy" "deploy_guardrails"').split('"NeverGrantPermissions"')[1]
    assert {"iam:CreateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy",
            "iam:DeleteRolePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"} <= _actions(deny)


def test_the_audit_log_is_locked_and_nothing_may_bypass_the_lock():
    lock = _block('resource "aws_s3_bucket_object_lock_configuration" "cloudtrail"')
    assert int(re.search(r"days = (\d+)", lock).group(1)) >= 365
    for tf in (REPO / "infrastructure").rglob("*.tf"):
        assert '"s3:BypassGovernanceRetention"' not in tf.read_text(), tf


def test_the_read_only_group_cannot_read_terraform_state():
    deny = _block('resource "aws_iam_group_policy" "read_only_deny_sensitive"').split('"DenyTerraformState"')[1]
    assert '"Deny"' in deny and _actions(deny) == {"s3:GetObject", "s3:GetObjectVersion"}
    assert "${aws_s3_bucket.tfstate.arn}/*" in deny
