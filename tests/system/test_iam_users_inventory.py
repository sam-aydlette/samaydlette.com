"""IAM users in Terraform (infrastructure/bootstrap/iam-users.tf) and the inventory.

Every IAM user is a component of type iam_user. Permissions come from groups
only: no Terraform in this repository attaches a policy to a user.
"""
import importlib.util
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ksi_users", REPO / "scripts" / "system" / "collect-inventory.py")
ksi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ksi)
BOOT = REPO / "infrastructure" / "bootstrap"
TF = (BOOT / "iam-users.tf").read_text()
BOUNDARY = json.loads((REPO / "docs" / "boundary" / "boundary-classification.json").read_text())


def _users():
    state = {"values": {"root_module": {"resources": [
        {"type": "aws_iam_user", "name": n, "address": f"aws_iam_user.{n}",
         "values": {"arn": f"arn:aws:iam::1:user/{n}", "name": n}}
        for n in ("operator", "read_only", "corroboration_collector")]}}}
    return ksi.build_cloud_components(state, {})


def test_each_user_is_an_inventoried_component_with_its_cloudformation_type():
    users = _users()
    assert [c["component_id"] for c in users] == [
        "aws::iam_user::operator", "aws::iam_user::read_only", "aws::iam_user::corroboration_collector"]
    assert {c["resource_type"] for c in users} == {"AWS::IAM::User"}


def test_users_are_placed_in_the_boundary():
    assert any("aws::iam_user::*" in g["match"] and g["zone"] == "system" for g in BOUNDARY["groups"])


def test_every_declared_user_is_in_a_group():
    users = re.findall(r'resource "aws_iam_user" "(\w+)"', TF)
    member = re.findall(r"user\s*=\s*aws_iam_user\.(\w+)\.name", TF + (BOOT / "main.tf").read_text())
    assert users and sorted(users) == sorted(set(member))


def policies_on_users(texts):
    return [t for text in texts for t in re.findall(r'resource "(aws_iam_user_policy(?:_attachment)?)"', text)]


def test_no_policy_is_attached_to_a_user():
    texts = [f.read_text() for f in (REPO / "infrastructure").rglob("*.tf") if ".terraform" not in f.parts]
    assert policies_on_users(texts) == []
    assert policies_on_users(['resource "aws_iam_user_policy_attachment" "x" {}']) == ["aws_iam_user_policy_attachment"]


def _state(resources):
    return {"values": {"root_module": {"resources": resources}}}


def test_each_principal_records_the_policies_it_carries():
    comps = ksi.build_cloud_components(_state([
        {"type": "aws_iam_group", "name": "operators", "address": "aws_iam_group.operators",
         "values": {"arn": "arn:aws:iam::1:group/ops", "name": "ops"}},
        {"type": "aws_iam_role", "name": "deploy", "address": "aws_iam_role.deploy",
         "values": {"arn": "arn:aws:iam::1:role/deploy", "name": "deploy-role"}},
        {"type": "aws_iam_group_policy", "name": "ops_inline", "address": "aws_iam_group_policy.ops_inline",
         "values": {"group": "ops", "name": "inline"}},
        {"type": "aws_iam_role_policy_attachment", "name": "legacy", "index": "A",
         "address": 'aws_iam_role_policy_attachment.legacy["A"]',
         "values": {"role": "deploy-role", "policy_arn": "arn:aws:iam::1:policy/A"}},
        # Names a group this state does not hold: left out, never put on another principal.
        {"type": "aws_iam_group_policy", "name": "stray", "address": "aws_iam_group_policy.stray",
         "values": {"group": "not-here", "name": "x"}},
    ]), {})
    by = {c["component_id"]: c["attributes"].get("policies") for c in comps}
    assert by["aws::iam_group::operators"] == [{"tf_address": "aws_iam_group_policy.ops_inline"}]
    assert by["aws::iam_role::deploy"] == [{"tf_address": 'aws_iam_role_policy_attachment.legacy["A"]',
                                            "policy_arn": "arn:aws:iam::1:policy/A"}]


def test_the_account_is_one_component_read_from_the_arns_the_build_saw():
    acct = ksi.build_account_component([{"native_id": "arn:aws:iam::123456789012:role/x"},
                                        {"native_id": "arn:aws:s3:::bucket"}])
    assert acct["component_id"] == "aws::account::primary" and acct["type"] == "account"
    assert acct["native_id"] == "arn:aws:iam::123456789012:root"
    assert acct["attributes"]["aliases"] == ["AWS::::Account:123456789012"]
    assert any("aws::account::*" in g["match"] for g in BOUNDARY["groups"])
    # No ARN naming an account, or two accounts: no component rather than a guess.
    assert ksi.build_account_component([{"native_id": "arn:aws:s3:::bucket"}]) is None
    assert ksi.build_account_component([{"native_id": "arn:aws:iam::111111111111:role/a"},
                                        {"native_id": "arn:aws:iam::222222222222:role/b"}]) is None
