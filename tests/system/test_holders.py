"""Holders (method REQ-LEV-11): who holds access to each component, read from
the IAM policy documents in Terraform state. A credential-precondition setting
is likely exploitable when a holder has an open likely-exploitable finding, so
the holder set must never be too small, and a holder nobody can name must leave
the component unresolved rather than look held by no one."""
import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ksi_holders", REPO / "scripts" / "system" / "collect-inventory.py")
ksi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ksi)

ACCT = "111122223333"
BUCKET = "arn:aws:s3:::site-bucket"
ROLE = f"arn:aws:iam::{ACCT}:role/app-role"
FN = f"arn:aws:lambda:us-east-2:{ACCT}:function:app"
GROUP = f"arn:aws:iam::{ACCT}:group/readers"
USER = f"arn:aws:iam::{ACCT}:user/reader"
CDN = f"arn:aws:cloudfront::{ACCT}:distribution/E1"
API = "arn:aws:apigateway:us-east-2::/apis/abc123"
LOGS_ROLE = f"arn:aws:iam::{ACCT}:role/logs-role"


def _doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _allow(action, resource, **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def _trust(principal):
    return _doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"})


def _state(*resources):
    return {"values": {"root_module": {"resources": [
        {"mode": "managed", "type": t, "name": n, "values": v} for t, n, v in resources]}}}


def _components():
    def comp(cid, ctype, arn):
        return {"component_id": cid, "type": ctype, "native_id": arn, "attributes": {}}
    return [
        comp("aws::object_store::site", "object_store", BUCKET),
        comp("aws::iam_role::app", "iam_role", ROLE),
        comp("aws::function::app", "function", FN),
        comp("aws::iam_group::readers", "iam_group", GROUP),
        comp("aws::iam_user::reader", "iam_user", USER),
        comp("aws::cdn_distribution::site", "cdn_distribution", CDN),
        comp("aws::api_gateway::app", "api_gateway", API),
        comp("aws::iam_role::logs", "iam_role", LOGS_ROLE),
        comp("aws::account::primary", "account", f"arn:aws:iam::{ACCT}:root"),
    ]


def _base(*extra):
    return _state(
        ("aws_iam_role", "app", {"arn": ROLE, "assume_role_policy": _trust({"Service": "lambda.amazonaws.com"})}),
        ("aws_iam_role_policy", "app", {"role": "app-role", "policy": _doc(_allow(["s3:GetObject", "s3:PutObject"],
                                                                              BUCKET + "/*"))}),
        ("aws_lambda_function", "app", {"arn": FN, "role": ROLE}),
        ("aws_iam_role", "logs", {"arn": LOGS_ROLE, "assume_role_policy": _trust({"Service": "lambda.amazonaws.com"})}),
        ("aws_iam_role_policy", "logs", {"role": "logs-role", "policy": _doc(_allow("logs:*", "*"))}),
        ("aws_iam_user_group_membership", "m", {"user": "reader", "groups": ["readers"]}),
        ("aws_iam_group_policy_attachment", "ro", {"group": "readers",
                                                    "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
        *extra,
    )


def _held(state):
    comps = _components()
    left = ksi.apply_holders(comps, [state])
    return {c["component_id"]: c["attributes"] for c in comps}, left


def test_a_role_granted_on_the_bucket_holds_it_and_so_does_the_function_running_as_it():
    attrs, left = _held(_base())
    held = attrs["aws::object_store::site"]["held_by"]
    assert "aws::iam_role::app" in held
    assert "aws::function::app" in held
    assert left == 0


def test_a_grant_on_another_service_is_not_access():
    """logs:* on every resource does not touch a bucket."""
    attrs, _ = _held(_base())
    assert "aws::iam_role::logs" not in attrs["aws::object_store::site"]["held_by"]


def test_a_read_only_managed_policy_holds_nothing():
    """Reading cannot exploit a missing backup, lock or log (operator, 2026-12-15)."""
    attrs, _ = _held(_base())
    for cid in ("aws::object_store::site", "aws::iam_role::app"):
        assert not {"aws::iam_group::readers", "aws::iam_user::reader"} & set(attrs[cid]["held_by"]), cid


def test_a_principal_that_can_only_read_the_bucket_does_not_hold_it():
    state = _base(("aws_iam_user_policy", "peek", {"user": "reader",
                                                   "policy": _doc(_allow(["s3:GetObject", "s3:ListBucket"], BUCKET))}))
    attrs, _ = _held(state)
    assert "aws::iam_user::reader" not in attrs["aws::object_store::site"]["held_by"]


def test_a_wildcard_verb_could_write_so_it_holds():
    state = _base(("aws_iam_user_policy", "all", {"user": "reader", "policy": _doc(_allow("s3:*", BUCKET))}))
    attrs, _ = _held(state)
    assert "aws::iam_user::reader" in attrs["aws::object_store::site"]["held_by"]


def test_reading_an_identity_is_not_acting_as_it():
    """A user who may only read the app role (iam:GetRole) holds neither the role
    nor what it holds."""
    state = _base(("aws_iam_user_policy", "peek", {"user": "reader", "policy": _doc(_allow("iam:GetRole", ROLE))}))
    attrs, _ = _held(state)
    assert "aws::iam_user::reader" not in attrs["aws::iam_role::app"]["held_by"]
    assert "aws::iam_user::reader" not in attrs["aws::object_store::site"]["held_by"]


def test_an_attached_policy_whose_body_is_not_in_state_grants_everything():
    """A customer policy managed outside Terraform is read as every action on
    every resource, including assuming roles, so the holder set errs large."""
    state = _base(("aws_iam_role_policy_attachment", "legacy",
                   {"role": "logs-role", "policy_arn": f"arn:aws:iam::{ACCT}:policy/legacy-outside-terraform"}))
    attrs, _ = _held(state)
    assert "aws::iam_role::logs" in attrs["aws::object_store::site"]["held_by"]
    # It can assume the app role, so it is among those who act as it.
    assert "aws::iam_role::logs" in attrs["aws::iam_role::app"]["held_by"]


def test_acting_as_an_identity_passes_on_what_it_holds():
    """A user allowed to assume the app role holds the bucket through it."""
    state = _base(("aws_iam_user_policy", "assume", {"user": "reader", "policy": _doc(_allow("sts:AssumeRole", ROLE))}))
    attrs, _ = _held(state)
    assert "aws::iam_user::reader" in attrs["aws::object_store::site"]["held_by"]


def test_a_service_acting_for_a_named_component_holds_through_it():
    """A bucket policy letting a service write for this distribution only names the
    distribution; one letting it only read names no holder."""
    def policy(action):
        return _doc(_allow(action, BUCKET + "/*", Principal={"Service": "cloudfront.amazonaws.com"},
                           Condition={"StringEquals": {"AWS:SourceArn": CDN}}))
    attrs, _ = _held(_base(("aws_s3_bucket_policy", "site", {"bucket": "site-bucket", "policy": policy("s3:PutObject")})))
    assert "aws::cdn_distribution::site" in attrs["aws::object_store::site"]["held_by"]
    attrs, _ = _held(_base(("aws_s3_bucket_policy", "site", {"bucket": "site-bucket", "policy": policy("s3:GetObject")})))
    assert "aws::cdn_distribution::site" not in attrs["aws::object_store::site"]["held_by"]


def test_an_api_invoke_permission_names_its_api_by_id():
    perm = {"function_name": "app", "principal": "apigateway.amazonaws.com",
            "source_arn": f"arn:aws:execute-api:us-east-2:{ACCT}:abc123/*/*"}
    attrs, left = _held(_base(("aws_lambda_permission", "api", perm)))
    assert "aws::api_gateway::app" in attrs["aws::function::app"]["held_by"]
    assert left == 0


def test_a_deny_only_resource_policy_names_no_holder():
    policy = _doc({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": BUCKET,
                   "Condition": {"Bool": {"aws:SecureTransport": "false"}}})
    attrs, left = _held(_base(("aws_s3_bucket_policy", "site", {"bucket": "site-bucket", "policy": policy})))
    assert left == 0 and "held_by" in attrs["aws::object_store::site"]


def test_a_trust_naming_a_principal_outside_the_inventory_leaves_what_the_role_holds_unresolved():
    """BROKEN FIXTURE: the app role trusts another account. Nobody can say who
    acts as it, so the bucket it holds has no holder list, and the method reads
    that as likely exploitable."""
    state = _base()
    for r in state["values"]["root_module"]["resources"]:
        if r["name"] == "app" and r["type"] == "aws_iam_role":
            r["values"]["assume_role_policy"] = _trust({"AWS": "arn:aws:iam::999988887777:root"})
    attrs, left = _held(state)
    assert "held_by" not in attrs["aws::object_store::site"]
    assert attrs["aws::object_store::site"]["held_by_unresolved"]
    assert left >= 1


def test_a_trust_naming_anyone_is_unresolved():
    state = _base()
    for r in state["values"]["root_module"]["resources"]:
        if r["name"] == "app" and r["type"] == "aws_iam_role":
            r["values"]["assume_role_policy"] = _trust("*")
    attrs, _ = _held(state)
    assert "held_by" not in attrs["aws::iam_role::app"]


def test_the_root_user_holds_everything_and_the_account_lists_its_identities():
    attrs, _ = _held(_base())
    for cid, a in attrs.items():
        if cid != "aws::account::primary":
            assert "aws::account::primary" in a["held_by"], cid
    assert attrs["aws::account::primary"]["identities"] == sorted([
        "aws::account::primary", "aws::function::app", "aws::iam_group::readers", "aws::iam_role::app",
        "aws::iam_role::logs", "aws::iam_user::reader"])


def test_nothing_recorded_carries_an_arn_or_an_account_number():
    attrs, _ = _held(_base())
    text = json.dumps({cid: {k: v for k, v in a.items() if k in ("held_by", "identities", "held_by_unresolved")}
                       for cid, a in attrs.items()})
    assert "arn:" not in text and ACCT not in text


def test_an_inline_role_policy_is_held_by_its_role_and_the_roles_holders():
    comps = _components() + [{"component_id": "aws::iam_policy::app_inline", "type": "iam_policy",
                              "native_id": "iam-role-policy::app-role/inline",
                              "attributes": {"attached_to_role": "app-role"}}]
    ksi.apply_holders(comps, [_base()])
    by = {c["component_id"]: c["attributes"] for c in comps}
    held = by["aws::iam_policy::app_inline"]["held_by"]
    assert "aws::iam_role::app" in held
    assert set(by["aws::iam_role::app"]["held_by"]) <= set(held)
