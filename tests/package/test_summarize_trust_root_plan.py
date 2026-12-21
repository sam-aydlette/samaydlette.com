"""The trust-root plan summary reports drift as data and never leaks attribute values."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[2] / "scripts" / "package" / "summarize-trust-root-plan.py"
)
spec = importlib.util.spec_from_file_location("summarize_trust_root_plan", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

NOW = "2026-09-28T12:00:00+00:00"


def plan(*changes):
    return {
        "resource_changes": [
            {
                "address": addr,
                "mode": mode,
                "change": {
                    "actions": actions,
                    "before": {
                        "arn": "arn:aws:iam::123456789012:role/x",
                        "policy": "{}",
                    },
                    "after": {
                        "arn": "arn:aws:iam::123456789012:role/x",
                        "policy": '{"Statement":[]}',
                    },
                },
            }
            for addr, mode, actions in changes
        ]
    }


def test_in_sync_when_nothing_changes():
    s = mod.summarize(
        plan(("aws_iam_role.deploy", "managed", ["no-op"])), 0, "abc", NOW
    )
    assert s["status"] == "in_sync" and s["changes"] == []


def test_pending_changes_are_listed_by_address_and_action():
    s = mod.summarize(
        plan(
            ("aws_iam_role.plan", "managed", ["create"]),
            ("aws_iam_role.deploy", "managed", ["update"]),
            ("data.aws_iam_policy_document.trust", "data", ["read"]),
        ),
        2,
        "abc",
        NOW,
    )
    assert s["status"] == "changes_pending"
    assert s["changes"] == [
        {"address": "aws_iam_role.deploy", "actions": ["update"]},
        {"address": "aws_iam_role.plan", "actions": ["create"]},
    ]


def test_error_when_the_plan_could_not_run():
    assert mod.summarize(None, 1, "abc", NOW)["status"] == "error"


def test_never_carries_attribute_values():
    text = json.dumps(
        mod.summarize(
            plan(("aws_iam_role.deploy", "managed", ["update"])), 2, "abc", NOW
        )
    )
    assert (
        "arn:aws" not in text and "123456789012" not in text and "Statement" not in text
    )


def test_not_observable_before_the_state_migration():
    s = mod.summarize(None, 1, "abc", NOW, state_empty=True)
    assert s["status"] == "not_observable" and s["changes"] == []


# The plan runs before the deploy's approval gate and the deploy reads the state
# after it. An operator apply in between makes the plan's pending changes
# describe a state that no longer exists; the summary must say so rather than
# publish them as waiting on a person (2026-10-05).
LINEAGE = "7a1c0f2e-0000-4000-8000-000000000000"


def pending(serial=41, lineage=LINEAGE):
    return mod.summarize(
        plan(("aws_cloudfront_distribution.website", "managed", ["update"])),
        2, "abc", NOW, state={"serial": serial, "lineage": lineage},
    )


def test_the_planned_against_state_version_is_recorded():
    assert pending()["state"] == {"serial": 41, "lineage": LINEAGE}
    assert "state" not in mod.summarize(None, 0, "abc", NOW)


def test_an_unchanged_state_leaves_the_plan_as_it_is():
    s = pending()
    assert mod.reconcile_state(s, 41, LINEAGE) == s


def test_an_apply_after_the_plan_supersedes_its_pending_changes():
    r = mod.reconcile_state(pending(), 42, LINEAGE)
    assert r["status"] == "superseded" and r["changes"] == []
    assert r["changes_at_plan"] == [{"address": "aws_cloudfront_distribution.website", "actions": ["update"]}]
    assert r["state_at_build"] == {"serial": 42, "lineage": LINEAGE}


def test_a_different_lineage_also_supersedes():
    assert mod.reconcile_state(pending(), 41, "other-lineage")["status"] == "superseded"


def test_an_unknown_version_on_either_side_is_not_evidence_of_staleness():
    s = pending()
    assert mod.reconcile_state(s, None, LINEAGE) == s
    assert mod.reconcile_state(s, 42, None) == s
    old = {k: v for k, v in s.items() if k != "state"}  # a plan from before this field
    assert mod.reconcile_state(old, 42, LINEAGE) == old


def test_an_error_or_unobservable_plan_is_never_rewritten():
    for s in (mod.summarize(None, 1, "abc", NOW, state={"serial": 1, "lineage": LINEAGE}),
              mod.summarize(None, 1, "abc", NOW, state_empty=True, state={"serial": 1, "lineage": LINEAGE})):
        assert mod.reconcile_state(s, 2, LINEAGE) == s


def test_reconcile_mode_rewrites_the_file_in_place(tmp_path):
    import subprocess
    import sys
    f = tmp_path / "trust-root-plan.json"
    f.write_text(json.dumps(pending()))
    subprocess.run([sys.executable, str(SCRIPT), "--reconcile-state", "42", LINEAGE, "--in", str(f)], check=True)
    assert json.loads(f.read_text())["status"] == "superseded"
