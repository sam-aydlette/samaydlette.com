"""Live settings against the Secure Configuration Guide (SCG-ENH-EXP, SCG-ENH-CMP).

infrastructure/lambda/settings.js exports the live value of each setting the
guide says the runtime emitter reads; scripts/package/compare-scg.py compares that
signed export, and the GitHub settings, with the guide. Each test changes one
input and shows the result changes with it.
"""

import base64
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "package" / "compare-scg.py"
FX = REPO / "tests" / "system" / "fixtures" / "gates" / "scg-drift"
NOW = "2026-12-14T13:00:00Z"
REG = json.loads((REPO / "data" / "secure-configuration.json").read_text())

_spec = importlib.util.spec_from_file_location("compare_scg", SCRIPT)
cmp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cmp)

crypto = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


def _export(fix_root_mfa=True):
    exp = json.loads((FX / "security-settings.json").read_text())
    exp["provenance"].pop("attestation")
    if fix_root_mfa:
        next(s for s in exp["settings"] if s["id"] == "root-mfa")["components"][0]["facts"]["root_mfa_enabled"] = True
    return exp


def _signed(tmp_path, exp):
    """Sign `exp` with a fresh test key, as the runtime Lambda signs with KMS."""
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    keyfile = tmp_path / "key.json"
    keyfile.write_text(json.dumps({"public_key_pem": pem, "public_key_sha256": hashlib.sha256(pem.encode()).hexdigest()}))
    canon = json.dumps(exp, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    doc = copy.deepcopy(exp)
    doc["provenance"]["attestation"] = {"type": "kms-ecdsa-p256",
                                        "signature": base64.b64encode(key.sign(canon, ec.ECDSA(hashes.SHA256()))).decode()}
    out = tmp_path / "security-settings.json"
    out.write_text(json.dumps(doc))
    return out, keyfile


def _run(settings, keyfile, now=NOW, github=FX / "github"):
    return subprocess.run([sys.executable, str(SCRIPT), "--gate", "--guide", str(FX / "secure-configuration-guide.json"),
                           "--settings", str(settings), "--pubkey", str(keyfile), "--github-recorded", str(github),
                           "--now", now], capture_output=True, text=True)


def test_every_observable_setting_matching_passes(tmp_path):
    out = _run(*_signed(tmp_path, _export()))
    assert out.returncode == 0, out.stdout
    assert "0 drift, 0 not-read, 4 not-observed" in out.stdout


def test_a_drifted_setting_fails_and_is_named(tmp_path):
    out = _run(*_signed(tmp_path, _export(fix_root_mfa=False)))
    assert out.returncode == 1
    assert "scg.compare: drift: root-mfa: aws::account::primary: root_mfa_enabled is false, expected eq true" in out.stdout


def test_a_value_the_guide_expects_but_was_not_read_fails(tmp_path):
    exp = _export()
    next(s for s in exp["settings"] if s["id"] == "user-pool-mfa")["components"][0]["facts"] = {}
    out = _run(*_signed(tmp_path, exp))
    assert out.returncode == 1 and "not-read: user-pool-mfa" in out.stdout


def test_a_setting_missing_from_the_export_fails(tmp_path):
    exp = _export()
    exp["settings"] = [s for s in exp["settings"] if s["id"] != "kms-rotation"]
    out = _run(*_signed(tmp_path, exp))
    assert out.returncode == 1 and "not-read: kms-rotation: not in a verified, fresh export" in out.stdout


def test_a_stale_export_is_not_used(tmp_path):
    out = _run(*_signed(tmp_path, _export()), now="2026-12-16T13:00:00Z")
    assert out.returncode == 1 and "export not used" in out.stdout


def test_an_export_whose_signature_does_not_verify_is_not_used(tmp_path):
    settings, _key = _signed(tmp_path, _export())
    out = _run(settings, FX / "test-key.json")
    assert out.returncode == 1 and "signature does not verify" in out.stdout


def test_a_github_setting_that_drifts_fails(tmp_path):
    gh = tmp_path / "github"
    shutil.copytree(FX / "github", gh)
    branch = json.loads((gh / "branch.json").read_text())
    branch["protection"]["required_status_checks"]["enforcement_level"] = "non_admins"
    (gh / "branch.json").write_text(json.dumps(branch))
    out = _run(*_signed(tmp_path, _export()), github=gh)
    assert out.returncode == 1 and "drift: main-required-checks" in out.stdout


def test_when_limits_a_setting_to_the_components_it_applies_to():
    e = next(s for s in REG["settings"] if s["id"] == "kms-rotation")["expected"]
    assert cmp.compare_facts(e, {"key_spec": "ECC_NIST_P256", "rotation_enabled": False}, "k")[0] == "match"
    assert cmp.compare_facts(e, {"key_spec": "SYMMETRIC_DEFAULT", "rotation_enabled": False}, "k")[0] == "drift"


def test_a_component_the_condition_excludes_needs_no_other_facts():
    # The reader does not read rotation for an asymmetric key; that is not a gap.
    e = next(s for s in REG["settings"] if s["id"] == "kms-rotation")["expected"]
    assert cmp.compare_facts(e, {"key_spec": "ECC_NIST_P256"}, "k")[0] == "match"
    assert cmp.compare_facts(e, {"key_spec": "SYMMETRIC_DEFAULT"}, "k")[0] == "not-read"
    assert cmp.compare_facts(e, {"rotation_enabled": True}, "k")[0] == "not-read"


def test_eq_fact_compares_a_live_value_with_its_deployed_one():
    e = next(s for s in REG["settings"] if s["id"] == "operator-admin-trust")["expected"]
    assert cmp.compare_facts(e, {"trust_policy_sha256": "a", "expected_trust_policy_sha256": "a"}, "r")[0] == "match"
    assert cmp.compare_facts(e, {"trust_policy_sha256": "a", "expected_trust_policy_sha256": "b"}, "r")[0] == "drift"
    assert cmp.compare_facts(e, {"trust_policy_sha256": None, "expected_trust_policy_sha256": None}, "r")[0] == "drift"


ACCESS_KEYS = next(s for s in REG["settings"] if s["id"] == "access-key-age")["expected"]


@pytest.mark.parametrize("active, oldest, result", [
    (1, 90, "match"), (1, 91, "drift"), (1, None, "drift"), (0, None, "match")])
def test_an_old_or_undated_access_key_is_drift(active, oldest, result):
    facts = {"active_access_keys": active, "oldest_active_key_days": oldest, "inactive_access_keys": 1}
    assert cmp.compare_facts(ACCESS_KEYS, facts, "u")[0] == result


def test_access_keys_that_were_not_read_are_not_a_match():
    assert cmp.compare_facts(ACCESS_KEYS, {}, "u")[0] == "not-read"


def test_the_guide_and_the_policy_name_the_same_rotation_window():
    rego = (REPO / "infrastructure" / "policy" / "runtime_status_iam.rego").read_text()
    assert f"access_key_max_age_days := {ACCESS_KEYS['assert'][0]['value']}\n" in rego


@node
def test_the_lambda_exports_only_the_named_facts_of_the_selected_components():
    guide = {"version": "9", "settings": [
        {"id": "root-mfa", "expected": next(s for s in REG["settings"] if s["id"] == "root-mfa")["expected"]},
        {"id": "ci-role-trust", "expected": next(s for s in REG["settings"] if s["id"] == "ci-role-trust")["expected"]},
        {"id": "access-key-age", "expected": ACCESS_KEYS},
        {"id": "github-only", "expected": {"source": "github", "assert": []}},
    ]}
    statuses = [
        {"component": {"component_id": "aws::account::primary", "type": "account", "attributes": {}},
         "input": {"type": "aws_account", "root_mfa_enabled": True, "root_access_keys": 0, "tags": {"Owner": "x"},
                   "read_errors": []}},
        {"component": {"component_id": "iam_role::deploy", "type": "iam_role",
                       "attributes": {"role_name": "github-actions-deploy-oidc"}},
         "input": {"trust_policy_sha256": "a", "expected_trust_policy_sha256": "a", "unlisted_inline_policies": [],
                   "read_errors": ["policies"]}},
        {"component": {"component_id": "iam_role::app", "type": "iam_role", "attributes": {"role_name": "app-role"}},
         "input": {"trust_policy_sha256": "z", "read_errors": []}},
        {"component": {"component_id": "iam_user::u", "type": "iam_user", "attributes": {}},
         "input": {"active_access_keys": 1, "inactive_access_keys": 2, "oldest_active_key_days": 7, "mfa_devices": 0,
                   "read_errors": []}},
    ]
    js = ("const {buildSettingsExport}=require(%s);"
          "process.stdout.write(JSON.stringify(buildSettingsExport(%s,%s,{signal_id:'s',fedramp_id:'F'},"
          "new Date('2026-12-14T12:00:00Z'))))") % (
        json.dumps(str(REPO / "infrastructure" / "lambda" / "settings.js")), json.dumps(guide), json.dumps(statuses))
    out = json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
    assert out["export_type"] == "security-settings" and out["deploy_signal_id"] == "s" and out["guide_version"] == "9"
    by = {s["id"]: s for s in out["settings"]}
    assert set(by) == {"root-mfa", "ci-role-trust", "access-key-age"}, "only runtime settings are exported"
    assert by["root-mfa"]["components"] == [{"component_id": "aws::account::primary",
                                              "facts": {"root_mfa_enabled": True}, "read_errors": []}]
    roles = by["ci-role-trust"]["components"]
    assert [c["component_id"] for c in roles] == ["iam_role::deploy"], "selected by role name"
    assert roles[0]["read_errors"] == ["policies"] and "unlisted_managed_policies" not in roles[0]["facts"]
    # `report` publishes a fact the comparison does not judge; nothing else is added.
    assert by["access-key-age"]["components"][0]["facts"] == {
        "active_access_keys": 1, "inactive_access_keys": 2, "oldest_active_key_days": 7}
    assert "tags" not in json.dumps(out)
