"""Every AWS resource the inventory can hold is checked live (VDR-TFR-MVX).

The runtime Lambda reads each inventoried resource and judges what it finds.
These tests fail a change that lets a resource type, or an IAM principal of the
bootstrap stack, enter the inventory without a live check:

- every AWS component type the inventory builder maps (CFN_TYPE_BY_NORMALIZED)
  has a reader in infrastructure/lambda/status.js or a check in index.js;
- every IAM principal infrastructure/bootstrap/ creates is named in
  local.bootstrap_iam in infrastructure/main.tf, which the Lambda's read grant
  is built from.
"""
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
LAMBDA = REPO / "infrastructure" / "lambda"
_spec = importlib.util.spec_from_file_location("bks", REPO / "scripts" / "system" / "collect-inventory.py")
bks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bks)

# Types index.js checks itself rather than through status.js.
INDEX_CHECKED = ("object_store", "cdn_distribution", "secrets_manager")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_every_aws_component_type_is_checked_live():
    r = subprocess.run(["node", "-e", "console.log(JSON.stringify(Object.keys(require(process.argv[1]).READERS)))",
                       str(LAMBDA / "status.js")], capture_output=True, text=True, check=True)
    readers = set(json.loads(r.stdout))
    index = (LAMBDA / "index.js").read_text()
    for t in INDEX_CHECKED:
        assert f"'{t}'" in index, f"index.js no longer checks {t}"
    unchecked = set(bks.CFN_TYPE_BY_NORMALIZED) - readers - set(INDEX_CHECKED)
    assert not unchecked, f"inventoried AWS types with no live check: {sorted(unchecked)}"


def _bootstrap_names():
    """{kind: {name}} for every IAM role, user, group and managed policy the
    bootstrap stack creates, with its variables and locals written as main.tf
    writes them."""
    text = "\n".join(p.read_text() for p in sorted((REPO / "infrastructure" / "bootstrap").glob("*.tf")))
    operator = re.search(r'variable "operator_user_name" \{.*?default\s*=\s*"([^"]+)"', text, re.S).group(1)
    names = {"roles": set(), "users": set(), "groups": set(), "policies": set()}
    kinds = {"role": "roles", "user": "users", "group": "groups", "policy": "policies"}
    for kind, body in re.findall(r'^resource "aws_iam_(role|user|group|policy)" "\w+" \{(.*?)^\}', text, re.S | re.M):
        name = re.search(r"^\s*name\s*=\s*(.+)$", body, re.M).group(1).strip()
        name = name.replace("var.operator_user_name", f'"{operator}"').replace("local.domain_dashed",
                                                                                  "local.status_prefix")
        names[kinds[kind]].add(name.strip('"'))
    return names


def _main_bootstrap_iam():
    text = (REPO / "infrastructure" / "main.tf").read_text()
    block = re.search(r"bootstrap_iam = \{(.*?)\n  \}", text, re.S).group(1)
    return {k: set(re.findall(r'"([^"]+)"', v)) for k, v in re.findall(r"^\s*(\w+)\s*=\s*\[(.*?)\]", block, re.M)}


def test_every_bootstrap_principal_is_readable():
    assert _main_bootstrap_iam() == _bootstrap_names()
