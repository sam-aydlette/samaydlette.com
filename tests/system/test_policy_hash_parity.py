"""IAM policy hashes agree between the inventory and the runtime Lambda.

scripts/system/collect-inventory.py (policy_sha256) hashes the policy Terraform holds;
infrastructure/lambda/status.js (policySha256) hashes the live one IAM returns.
The runtime rule iam_policy_drift compares the two, so they must give the same
hash for the same policy, whatever its formatting, and a different hash for a
different policy.
"""
import importlib.util
import json
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
_spec = importlib.util.spec_from_file_location("bks", REPO / "scripts" / "system" / "collect-inventory.py")
bks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bks)

ACCOUNT = "123456789012"

DOCS = [
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                             "Principal": {"Service": "lambda.amazonaws.com"}}]},
    {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
                                            "Resource": [f"arn:aws:s3:::b-{ACCOUNT}/*", "arn:aws:s3:::a/*"]}},
    {"Version": "2012-10-17", "Statement": [
        {"Sid": "Oidc", "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
         "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"},
         "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                       "StringLike": {"token.actions.githubusercontent.com:sub": ["repo:o/r:ref:b", "repo:o/r:env:p"]},
                       "Bool": {"aws:SecureTransport": True}}},
        {"Effect": "Deny", "NotAction": ["iam:*"], "NotResource": "*", "Principal": "*"}]},
]

NODE = """
const { policySha256 } = require(process.argv[1]);
const docs = JSON.parse(require('fs').readFileSync(0, 'utf8'));
console.log(JSON.stringify(docs.map(policySha256)));
"""


def node_hashes(encoded):
    r = subprocess.run(["node", "-e", NODE, str(REPO / "infrastructure" / "lambda" / "status.js")],
                       input=json.dumps(encoded), capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def reordered(doc):
    """The same policy, every list reversed and single values wrapped or unwrapped."""
    out = json.loads(json.dumps(doc))
    stmts = out["Statement"] if isinstance(out["Statement"], list) else [out["Statement"]]
    for st in stmts:
        for k in ("Action", "NotAction", "Resource", "NotResource"):
            if k in st:
                st[k] = list(reversed(st[k])) if isinstance(st[k], list) else [st[k]]
    return out


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_inventory_and_lambda_hash_every_policy_alike():
    python = [bks.policy_sha256(d) for d in DOCS]
    lam = node_hashes([urllib.parse.quote(json.dumps(reordered(d), indent=4)) for d in DOCS])
    assert python == lam
    assert len(set(python)) == len(DOCS)


def test_formatting_and_order_do_not_change_the_hash():
    for d in DOCS:
        assert bks.policy_sha256(d) == bks.policy_sha256(json.dumps(reordered(d), indent=2))


def test_a_changed_policy_changes_the_hash():
    changed = json.loads(json.dumps(DOCS[1]))
    changed["Statement"]["Action"].append("s3:DeleteObject")
    assert bks.policy_sha256(changed) != bks.policy_sha256(DOCS[1])


def test_the_hash_is_taken_without_the_account():
    other = json.loads(json.dumps(DOCS[1]).replace(ACCOUNT, "210987654321"))
    assert bks.policy_sha256(other) == bks.policy_sha256(DOCS[1])
