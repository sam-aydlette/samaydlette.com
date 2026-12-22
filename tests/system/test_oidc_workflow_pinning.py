"""Each CI OIDC role trusts only named workflow files (infrastructure/bootstrap/).

The sub condition scopes a role to an environment or ref; job_workflow_ref
scopes it to the workflow file that may present the token. Without it, any
workflow on main that declared the environment could assume the role. A called
workflow can be called by any file, so a statement that trusts one also pins
the caller, by name: that is what the token carries (SCN-2026-070).
"""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BOOT = REPO / "infrastructure" / "bootstrap"
WORKFLOWS = REPO / ".github" / "workflows"
CLAIM = "token.actions.githubusercontent.com:"
DEPLOY, NIGHTLY = "deploy_workflow_name", "evidence_nightly_workflow_name"
# (file, document): each statement's (called workflow files, variable naming the caller).
PIN = {
    ("main.tf", "trust"): [(["deploy-with-opa.yml@refs/heads/main"], None), (["system-deploy.yml@refs/heads/main"], DEPLOY)],
    ("evidence-nightly.tf", "evidence_nightly_trust"): [(["evidence-nightly.yml@refs/heads/main"], None),
                                                        (["trust-publish.yml@refs/heads/main"], NIGHTLY)],
    ("plan-role.tf", "plan_trust"): [(["deploy-with-opa.yml@refs/pull/*/merge", "deploy-with-opa.yml@refs/heads/main"], None)],
    ("publish-role.tf", "publish_trust"): [(["trust-publish.yml@refs/heads/main"], DEPLOY)],
}
# The one file that may carry each caller name.
CALLERS = {DEPLOY: "deploy.yml", NIGHTLY: "evidence-nightly.yml"}


def statements(text, doc):
    """Each statement of a trust policy document as {claim: (test, raw values)}."""
    body = re.search(rf'data "aws_iam_policy_document" "{doc}" \{{(.*?)\n\}}', text, re.S).group(1)
    out = []
    for st in re.findall(r"\n  statement \{(.*?)\n  \}", body, re.S):
        claims = {}
        for cond in re.findall(r"condition \{(.*?)\n    \}", st, re.S):
            name = re.search(r'variable\s*=\s*"([^"]+)"', cond).group(1).removeprefix(CLAIM)
            claims[name] = (re.search(r'test\s*=\s*"(\w+)"', cond).group(1),
                            re.search(r"values\s*=\s*\[(.*?)\n?\s*\]\n", cond + "\n", re.S).group(1))
        out.append(claims)
    return out


def workflow_pins(text, doc):
    """Each statement's workflow files and caller variable; None for a claim it does not check."""
    pins = []
    for claims in statements(text, doc):
        ref, caller = claims.get("job_workflow_ref"), claims.get("workflow")
        files = ref and [v.removeprefix("${var.github_repo}/.github/workflows/") for v in re.findall(r'"([^"]+)"', ref[1])]
        pins.append((files, caller and caller[1].strip().removeprefix("var.")))
    return pins


def workflow_names():
    """{file: name} of every workflow."""
    return {p.name: re.search(r"^name:\s*(.+?)\s*$", p.read_text(), re.M).group(1).strip("\"'")
            for p in WORKFLOWS.glob("*.y*ml")}


def default(var):
    text = (BOOT / "publish-role.tf").read_text()
    return re.search(rf'variable "{var}" \{{.*?default\s*=\s*"([^"]+)"', text, re.S).group(1)


@pytest.mark.parametrize("file,doc", list(PIN))
def test_each_role_trusts_only_its_workflows(file, doc):
    assert workflow_pins((BOOT / file).read_text(), doc) == PIN[(file, doc)]


def test_every_oidc_trust_policy_is_pinned_here():
    found = {(p.name, d) for p in BOOT.glob("*.tf") for d, body in
             re.findall(r'data "aws_iam_policy_document" "(\w+)" \{(.*?)\n\}', p.read_text(), re.S)
             if "sts:AssumeRoleWithWebIdentity" in body}
    assert found == set(PIN)


@pytest.mark.parametrize("file,doc", list(PIN))
def test_a_statement_that_trusts_a_called_workflow_pins_every_claim_exactly(file, doc):
    for claims in statements((BOOT / file).read_text(), doc):
        if "workflow" in claims:
            assert set(claims) == {"aud", "sub", "repository_id", "job_workflow_ref", "workflow"}
            assert all(test == "StringEquals" for test, _ in claims.values())
            assert not any("*" in v for _, v in claims.values())


def test_a_trust_policy_without_the_pin_is_detected():
    text = (BOOT / "main.tf").read_text()
    unpinned = text.replace(CLAIM + "job_workflow_ref", CLAIM + "actor")
    assert all(files is None for files, _ in workflow_pins(unpinned, "trust"))


@pytest.mark.parametrize("var,file", CALLERS.items())
def test_only_one_workflow_carries_each_trusted_caller_name(var, file):
    carriers = [f for f, n in workflow_names().items() if n == default(var)]
    assert carriers == [file]


def test_only_the_deploy_and_the_nightly_call_the_privileged_workflows():
    allowed = {"system-deploy.yml": {"deploy.yml"}, "trust-publish.yml": {"deploy.yml", "evidence-nightly.yml"},
               # It signs the package: whoever calls it gets a package signature. The certificate also names the
               # calling workflow, so a verifier can tell a refresh from a reviewed deploy.
               "package-build.yml": {"deploy.yml", "evidence-nightly.yml"}}
    for called, callers in allowed.items():
        using = {p.name for p in WORKFLOWS.glob("*.y*ml") if re.search(rf"uses:.*/{re.escape(called)}\b", p.read_text())}
        assert using <= callers, called


def test_the_publish_role_writes_only_the_published_evidence():
    text = (BOOT / "publish-role.tf").read_text()
    doc = re.search(r'data "aws_iam_policy_document" "publish" \{(.*?)\n\}', text, re.S).group(1)
    allows = [s for s in re.findall(r"\n  statement \{(.*?)\n  \}", doc, re.S) if '"Allow"' in s]
    actions = {a for s in allows for a in re.findall(r'"((?:s3|cloudfront|iam|sts|lambda|kms):[^"]+)"', s) if a != "s3:prefix"}
    assert actions == {"s3:PutObject", "s3:GetObject", "s3:ListBucket", "cloudfront:CreateInvalidation",
                       "cloudfront:GetInvalidation", "lambda:InvokeFunction"}
    assert ':function:${local.domain_dashed}-opa-compliance"]' in next(s for s in allows if "lambda:InvokeFunction" in s)
    put = next(s for s in allows if "s3:PutObject" in s)
    assert re.search(r"resources = (\[.*\])", put).group(1) == '["arn:aws:s3:::${var.domain_name}/.well-known/*"]'
