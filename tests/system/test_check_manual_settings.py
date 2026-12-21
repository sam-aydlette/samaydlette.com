"""The hand-applied settings are compared with their expected values in code.

Pure-function tests over recorded API shapes; nothing here calls the network.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("cms", REPO / "scripts" / "system" / "check-manual-settings.py")
assert spec and spec.loader
cms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cms)

ENVS = {"environments": [
    {"name": "prod", "protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User"}]}]},
    {"name": "evidence-nightly", "protection_rules": [{"type": "branch_policy"}]},
]}
BRANCH = {"protected": True, "protection": {"required_status_checks": {
    "enforcement_level": "everyone", "contexts": sorted(cms.EXPECTED_REQUIRED_CHECKS)}}}


def test_github_settings_as_expected_are_ok():
    r = cms.evaluate_github(ENVS, ["main"], BRANCH)
    assert r["status"] == "ok" and r["facts"]["prod_required_reviewers"] == 1


def test_github_drift_is_named():
    envs = {"environments": [{"name": "prod", "protection_rules": []}, {"name": "evidence-nightly"}]}
    branch = {"protected": True, "protection": {"required_status_checks": {"enforcement_level": "non_admins", "contexts": ["Security Scan"]}}}
    r = cms.evaluate_github(envs, ["main", "feature/*"], branch)
    assert r["status"] == "attention"
    for phrase in ("no required reviewer", "not only main", "does not require", "administrators"):
        assert phrase in r["detail"]


def test_github_results_carry_no_reviewer_identity():
    envs = {"environments": [{"name": "prod", "protection_rules": [
        {"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"login": "someone"}}]}]},
        {"name": "evidence-nightly"}]}
    assert "someone" not in json.dumps(cms.evaluate_github(envs, ["main"], BRANCH))


def test_dnssec_needs_every_resolver_to_authenticate_and_see_the_ds():
    good = {"Status": 0, "AD": True, "Answer": [{"type": 43}]}
    assert cms.evaluate_dnssec({"A": good, "B": good})["status"] == "ok"
    assert cms.evaluate_dnssec({"A": good, "B": {"Status": 0, "AD": False, "Answer": []}})["status"] == "attention"
    assert cms.evaluate_dnssec({"A": {"Status": 2, "AD": False}})["status"] == "attention"


def test_sns_needs_a_confirmed_subscription_and_none_pending():
    assert cms.evaluate_sns({"SubscriptionsConfirmed": "1", "SubscriptionsPending": "0"})["status"] == "ok"
    assert cms.evaluate_sns({"SubscriptionsConfirmed": "0", "SubscriptionsPending": "1"})["status"] == "attention"
    assert cms.evaluate_sns({"SubscriptionsConfirmed": "1", "SubscriptionsPending": "1"})["status"] == "attention"


def test_unreadable_sources_are_not_observed(monkeypatch):
    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(cms, "_get_json", boom)
    assert cms.check_github()["status"] == "not_observed"
    assert cms.check_dnssec()["status"] == "not_observed"


# --- the nightly's github.settings check (VDR-TFR-MVX): --gate ------------------------

def _recorded(tmp_path, envs=ENVS, policies=("main",), branch=BRANCH):
    (tmp_path / "environments.json").write_text(json.dumps(envs))
    (tmp_path / "policies.json").write_text(json.dumps({"branch_policies": [{"name": n} for n in policies]}))
    (tmp_path / "branch.json").write_text(json.dumps(branch))
    return ["--gate", "--github-recorded", str(tmp_path)]


def test_the_gate_passes_settings_as_expected(tmp_path, capsys):
    assert cms.main(_recorded(tmp_path)) == 0
    assert "github.settings: ok" in capsys.readouterr().err


def test_the_gate_fails_a_missing_reviewer_or_a_wider_nightly_branch_policy(tmp_path, capsys):
    no_reviewer = {"environments": [{"name": "prod", "protection_rules": []}, {"name": "evidence-nightly"}]}
    assert cms.main(_recorded(tmp_path, envs=no_reviewer)) == 1
    assert "no required reviewer" in capsys.readouterr().err
    assert cms.main(_recorded(tmp_path, policies=("main", "release/*"))) == 1
    assert "not only main" in capsys.readouterr().err


def test_the_gate_fails_a_dropped_check_or_one_admins_may_skip(tmp_path, capsys):
    dropped = {"protected": True, "protection": {"required_status_checks": {
        "enforcement_level": "everyone", "contexts": sorted(cms.EXPECTED_REQUIRED_CHECKS - {"scn-tag"})}}}
    assert cms.main(_recorded(tmp_path, branch=dropped)) == 1
    assert "does not require: scn-tag" in capsys.readouterr().err
    lax = {"protected": True, "protection": {"required_status_checks": {
        "enforcement_level": "non_admins", "contexts": sorted(cms.EXPECTED_REQUIRED_CHECKS)}}}
    assert cms.main(_recorded(tmp_path, branch=lax)) == 1


def test_the_gate_fails_when_github_cannot_be_read(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(cms, "_get_json", boom)
    assert cms.main(["--gate"]) == 1
    assert "not_observed" in capsys.readouterr().err
    assert cms.main(["--gate", "--github-recorded", str(tmp_path / "absent")]) == 1
