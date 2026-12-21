# =============================================================================
# Reconciliation, system layer (scripts/system/reconcile-system.py): invariant (a), live
# AWS against the collected inventory. Invariant (i) is in
# test_reconcile_classification.py.
# =============================================================================
import importlib.util
import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("reconcile_system", REPO / "scripts" / "system" / "reconcile-system.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


rc = _load()

# The AWS-documentation example account. Nothing here validates or asserts the
# value, so it stays synthetic rather than naming the real one in a public repo.
ACCOUNT = "123456789012"
ARN_LAMBDA = f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:app"
ARN_BUCKET = "arn:aws:s3:::samaydlette.com"
INVENTORY = {"components": [
    {"component_id": "aws::function::app", "native_id": ARN_LAMBDA},
    {"component_id": "aws::object_store::website", "native_id": ARN_BUCKET},
]}


def test_a_completeness_catches_missing_live_resource():
    extra = f"arn:aws:secretsmanager:us-east-2:{ACCOUNT}:secret:zzz"
    v = rc.check_a_completeness(INVENTORY, {ARN_LAMBDA, ARN_BUCKET, extra})
    # Named with ACCOUNT in place of the account ID: the message goes to a public log.
    assert any("not in inventory" in x and extra.replace(ACCOUNT, "ACCOUNT") in x for x in v)
    assert not any(ACCOUNT in x for x in v)


def test_a_completeness_rejects_arn_that_extends_an_inventoried_one():
    """The hole the prefix match opened: a live resource whose ARN merely EXTENDS
    an inventoried one is a different resource and must still fail the sweep.

    Log groups and per-purpose buckets are where this bites — '<name>-archive'
    next to an inventoried '<name>'. Under the old prefix comparison this passed
    deny-by-default silently, which is the one thing invariant (a) exists to stop.
    """
    extends = ARN_BUCKET + "-archive"
    v = rc.check_a_completeness(INVENTORY, {ARN_LAMBDA, ARN_BUCKET, extends})
    assert any(extends in x for x in v), v


def test_a_completeness_still_tolerates_log_group_wildcard():
    """The ':*' suffix is the one ARN-form difference that is genuinely the same
    resource, and the normalization that replaced the prefix match must keep it."""
    base = "arn:aws:logs:us-east-2:%s:log-group:/aws/lambda/app" % ACCOUNT
    inventory = {"components": [{"component_id": "lg", "native_id": base}]}
    assert rc.check_a_completeness(inventory, {base + ":*"}) == []


def test_state_backend_bucket_excluded_from_live_sweep():
    # The Terraform state bucket is management-plane (bootstrap-managed) and must
    # be excluded from the (a) live completeness sweep; real system buckets are not.
    assert rc.is_state_backend_bucket("samaydlette-com-tfstate") is True
    assert rc.is_state_backend_bucket("samaydlette-com-logs") is False
    assert rc.is_state_backend_bucket("samaydlette.com") is False
    assert rc.is_state_backend_bucket("") is False


def _fake_aws(monkeypatch, users):
    """Stand in for the AWS CLI: no system resources, and the given IAM users."""
    def run(cmd, **_):
        out = {"list-users": {"Users": [{"Arn": a} for a in users]}}.get(cmd[2], {})
        return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")
    monkeypatch.setattr(rc.subprocess, "run", run)


def test_a_enumerates_every_iam_user_whatever_its_name(monkeypatch):
    users = [f"arn:aws:iam::{ACCOUNT}:user/operator", f"arn:aws:iam::{ACCOUNT}:user/someone-else"]
    _fake_aws(monkeypatch, users)
    assert rc.enumerate_live_arns() == set(users)


def test_a_an_iam_user_outside_the_inventory_fails_completeness(monkeypatch):
    known, rogue = f"arn:aws:iam::{ACCOUNT}:user/operator", f"arn:aws:iam::{ACCOUNT}:user/rogue"
    _fake_aws(monkeypatch, [known, rogue])
    inventory = {"components": [{"component_id": "aws::iam_user::operator", "native_id": known}]}
    v = rc.check_a_completeness(inventory, rc.enumerate_live_arns())
    assert v == ["(a) live resource not in inventory: arn:aws:iam::ACCOUNT:user/rogue"]


def test_without_live_aws_nothing_is_checked_and_both_invariants_are_deferred(tmp_path):
    out = tmp_path / "h.json"
    assert rc.main(["--inventory", str(tmp_path / "absent.json"), "--handoff", str(out)]) == 0
    assert json.loads(out.read_text()) == {"schema": "reconcile-handoff/1", "layer": "system",
                                           "held": [], "deferred": ["a", "i"]}


def test_a_live_resource_outside_the_collection_fails_and_hands_nothing_on(tmp_path):
    inv, live, out = tmp_path / "inv.json", tmp_path / "live.json", tmp_path / "h.json"
    inv.write_text(json.dumps(INVENTORY))
    live.write_text(json.dumps([ARN_LAMBDA, ARN_BUCKET, ARN_BUCKET + "-archive"]))
    assert rc.main(["--inventory", str(inv), "--live-fixture", str(live), "--handoff", str(out)]) == 1
    assert not out.exists()
    live.write_text(json.dumps([ARN_LAMBDA, ARN_BUCKET]))
    assert rc.main(["--inventory", str(inv), "--live-fixture", str(live), "--handoff", str(out)]) == 0
    assert json.loads(out.read_text())["held"] == ["a"]
