"""Deploy-vs-runtime divergence detection (infrastructure/lambda/divergence.js).

The runtime Lambda re-evaluates the live account a day after the deploy gate
evaluated the plan. Both run the same compiled policy, so a disagreement means
something — but only if "the resource regressed" is kept distinct from "the
evaluator could not look".

That distinction is the whole point of these tests. The pipeline published four
KSIs as failing at runtime and passing at deploy for four weeks, and the cause
was an IAM gap on one bucket, not drift. Any consumer that acts on this signal
(alerting, gating, rollback) keys on `status == "diverged"`, so a read failure
being classified as a regression is a correctness defect with real blast radius,
not a cosmetic one.

The module under test is deliberately free of AWS-SDK imports (same reason
canonical.js is), so it runs under plain node with no node_modules present.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))
import deploy_workflows  # noqa: E402

MODULE = REPO / "infrastructure" / "lambda" / "divergence.js"
RUNTIME_FIXTURE = REPO / "tests" / "system" / "fixtures" / "dispositions" / "runtime-signal.json"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node not available"
)


DEPLOY_SIGNAL = {
    "signal_id": "sig-deploy-1",
    "emitted_at": "2026-08-05T10:03:34Z",
    "provenance": {"source": {"commit": "abc1234"}},
    "ksis": [
        {"id": "KSI-SVC-SIN", "status": "pass"},
        {"id": "KSI-CNA-ULN", "status": "pass"},
        {"id": "KSI-PIY-GIV", "status": "pass"},
        {"id": "KSI-RPL-ABO", "status": "pass"},
        {"id": "KSI-MLA-EVC", "status": "pass"},
        {"id": "KSI-ALREADY-RED", "status": "fail"},
    ],
}


def divergence(validations, deploy_signal=None, inspect=None):
    """Call computeDivergence in node and return the parsed result."""
    payload = json.dumps({
        "deploy": deploy_signal if deploy_signal is not None else DEPLOY_SIGNAL,
        "validations": validations,
        "inspect": inspect,
    })
    script = (
        f"const {{computeDivergence,rulesFromInspect}} = require({json.dumps(str(MODULE))});"
        "let raw='';process.stdin.on('data',d=>raw+=d).on('end',()=>{"
        "const {deploy,validations,inspect}=JSON.parse(raw);"
        "process.stdout.write(JSON.stringify(computeDivergence(deploy,validations,inspect&&rulesFromInspect(inspect))));});"
    )
    out = subprocess.run(
        ["node", "-e", script], input=payload, capture_output=True, text=True, check=True
    )
    return json.loads(out.stdout)


def fail(*violations):
    return [{"result": "fail", "violations": list(violations)}]


def viol(rule_id, category, ksi_ids):
    return {"id": rule_id, "category": category, "ksi_ids": ksi_ids}


def inspect_doc(*rules):
    """An `opa inspect -a` document with one annotated rule per (id, ksi_ids, resource_types)."""
    return {"annotations": [{"annotations": {"scope": "rule", "custom": {
        "id": i, "ksi_ids": k, "resource_types": t}}} for i, k, t in rules]}


def test_all_passing_converges():
    d = divergence([{"result": "pass", "violations": []}])
    assert d["status"] == "converged"
    assert d["regressions"] == []
    assert d["unassessed"] == []


def test_genuine_drift_is_a_regression():
    """A resource-category failure on a KSI the deploy gate passed is drift."""
    d = divergence(fail(viol("versioning_disabled", "infrastructure", ["KSI-RPL-ABO"])))
    assert d["status"] == "diverged"
    assert [r["ksi_id"] for r in d["regressions"]] == ["KSI-RPL-ABO"]
    assert d["regressions"][0]["deploy_status"] == "pass"
    assert d["regressions"][0]["runtime_status"] == "fail"


def test_read_failure_is_not_drift():
    """THE regression test for the four-week false positive.

    A category:input violation means the evaluator never reached a verdict. It
    must degrade the signal, never report the resource as regressed — otherwise
    a missing IAM grant reads as infrastructure drift and anything acting on
    `diverged` fires on an observer fault.
    """
    d = divergence(fail(viol("resource_read_error", "input", ["KSI-MLA-EVC"])))
    assert d["status"] == "degraded"
    assert d["regressions"] == []
    assert [r["ksi_id"] for r in d["unassessed"]] == ["KSI-MLA-EVC"]
    assert d["unassessed"][0]["runtime_status"] == "unassessed"


def test_read_failure_never_masks_real_drift():
    """A read error on one attribute must not suppress a real regression."""
    d = divergence(fail(
        viol("versioning_disabled", "infrastructure", ["KSI-RPL-ABO"]),
        viol("resource_read_error", "input", ["KSI-MLA-EVC"]),
    ))
    assert d["status"] == "diverged"
    assert [r["ksi_id"] for r in d["regressions"]] == ["KSI-RPL-ABO"]
    assert [r["ksi_id"] for r in d["unassessed"]] == ["KSI-MLA-EVC"]


def test_no_divergence_when_both_sides_already_agree():
    """A KSI already failing at deploy time is an open finding, not a divergence."""
    d = divergence(fail(viol("some_rule", "infrastructure", ["KSI-ALREADY-RED"])))
    assert d["status"] == "converged"
    assert d["regressions"] == []


def test_a_ksi_not_evaluated_at_deploy_can_regress():
    """No attributed check at deploy is not agreement that the KSI fails."""
    deploy = dict(DEPLOY_SIGNAL, ksis=[{"id": "KSI-IAM-ELP", "status": "not-evaluated"}])
    d = divergence(fail(viol("public_route", "infrastructure", ["KSI-IAM-ELP"])), deploy_signal=deploy)
    assert d["status"] == "diverged"
    assert [(r["ksi_id"], r["deploy_status"]) for r in d["regressions"]] == [("KSI-IAM-ELP", "not-evaluated")]


def test_violation_without_ksi_ids_is_counted_not_dropped():
    """An unattributable failure must degrade the signal rather than vanish."""
    d = divergence(fail({"id": "input_error", "category": "input"}))
    assert d["unattributed_failures"] == 1
    assert d["status"] == "degraded"


def test_multiple_rules_on_one_ksi_are_deduped_and_sorted():
    d = divergence(fail(
        viol("missing_required_tags", "infrastructure", ["KSI-PIY-GIV"]),
        viol("missing_classification_tag", "infrastructure", ["KSI-PIY-GIV"]),
    ))
    assert [r["ksi_id"] for r in d["regressions"]] == ["KSI-PIY-GIV"]
    assert d["regressions"][0]["violation_ids"] == [
        "missing_classification_tag",
        "missing_required_tags",
    ]


def test_records_what_it_compared_against():
    """The verdict is only meaningful with the deploy signal it was compared to."""
    d = divergence([{"result": "pass", "violations": []}])
    assert d["compared_against"] == {
        "signal_id": "sig-deploy-1",
        "emitted_at": "2026-08-05T10:03:34Z",
        "commit": "abc1234",
    }
    # No rule list: how many KSIs were checked live is unknown, so no number is given.
    assert not {"ksis_compared", "ksis_total", "ksis_without_live_check"} & set(d)


def test_deploy_signal_without_ksis_reports_nothing_comparable():
    """A deploy signal carrying no KSIs must not silently read as converged-and-clean."""
    d = divergence(
        fail(viol("versioning_disabled", "infrastructure", ["KSI-RPL-ABO"])),
        deploy_signal={"signal_id": "s", "emitted_at": "t", "provenance": {}},
        inspect=inspect_doc(("versioning_disabled", ["KSI-RPL-ABO"], ["aws_s3_bucket"])),
    )
    assert (d["ksis_compared"], d["ksis_total"], d["ksis_without_live_check"]) == (0, 0, [])
    # Nothing to compare against, so no regression can be asserted.
    assert d["regressions"] == []
    assert d["compared_against"]["commit"] is None


# --- how many KSIs were really checked live ----------------------------------------

BUCKET = {"component_id": "b", "attributes": {"tf_type": "aws_s3_bucket"}}
CHECKED_BUCKET = [{"policy": {"id": "terraform.compliance"}, "result": "pass", "component_refs": ["b"], "violations": []}]


def test_ksis_with_no_live_check_are_not_counted_as_compared():
    """Known bad: the block used to report every KSI in the deploy signal as compared."""
    d = divergence(CHECKED_BUCKET, dict(DEPLOY_SIGNAL, components=[BUCKET]), inspect_doc(
        ("versioning_disabled", ["KSI-RPL-ABO"], ["aws_s3_bucket"]),
        ("weak_tls", ["KSI-SVC-SIN"], ["aws_cloudfront_distribution"]),  # nothing of this type was read
        ("input_error", ["KSI-PIY-GIV"], []),                            # names no type it evaluates
        ("not_in_signal", ["KSI-ELSEWHERE"], ["*"]),                     # not one of the deploy signal's KSIs
    ))
    assert (d["ksis_compared"], d["ksis_total"]) == (1, 6)
    assert d["ksis_without_live_check"] == ["KSI-ALREADY-RED", "KSI-CNA-ULN", "KSI-MLA-EVC", "KSI-PIY-GIV", "KSI-SVC-SIN"]
    # Unchecked is not a verdict: nothing regressed, failed or changed the status.
    assert (d["status"], d["regressions"], d["unassessed"]) == ("converged", [], [])


def test_a_rule_list_with_no_rules_leaves_the_count_unknown():
    d = divergence(CHECKED_BUCKET, dict(DEPLOY_SIGNAL, components=[BUCKET]), {"annotations": []})
    assert "ksis_compared" not in d and "ksis_total" not in d


@pytest.mark.parametrize("inspect", [None, inspect_doc(("versioning_disabled", ["KSI-RPL-ABO"], ["aws_s3_bucket"]))])
def test_old_and_new_blocks_fit_the_published_schema(inspect):
    schema = json.loads((REPO / "infrastructure" / "schemas" / "ksi-signal.schema.json").read_text())
    block = {"$defs": schema["$defs"], "$ref": "#/$defs/divergence"}
    jsonschema.validate(divergence(CHECKED_BUCKET, dict(DEPLOY_SIGNAL, components=[BUCKET]), inspect), block)
    jsonschema.validate(json.loads(RUNTIME_FIXTURE.read_text())["divergence"], block)  # published before the counts


# index.js with the AWS SDK stubbed and a policy that always passes, run from a
# copy of the package directory.
HARNESS = r"""
const Module = require('module');
const load = Module._load;
Module._load = function (req, ...rest) {
  if (req.startsWith('@aws-sdk/') || req === '@open-policy-agent/opa-wasm') return new Proxy({}, { get: () => function () {} });
  return load.call(this, req, ...rest);
};
const { buildRuntimeSignal } = require(process.argv[1]);
const s3 = { send: async () => ({}) };
const policy = { evaluate: () => [{ result: { compliant: true, violations: [] } }] };
buildRuntimeSignal(JSON.parse(process.argv[2]), s3, null, null, policy, 'v', 'arn:aws:lambda:us-east-2:000000000000:function:f')
  .then((s) => process.stdout.write(JSON.stringify(s.divergence)));
"""


def packaged(tmp_path, rules):
    for f in MODULE.parent.glob("*.js"):
        shutil.copy(f, tmp_path)
    if rules is not None:
        (tmp_path / "policy-rules.json").write_text(rules)
    bucket = {"component_id": "b", "type": "object_store", "attributes": {"id": "x", "tf_type": "aws_s3_bucket"}}
    out = subprocess.run(["node", "-e", HARNESS, str(tmp_path / "index.js"),
                          json.dumps(dict(DEPLOY_SIGNAL, components=[bucket]))], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_the_lambda_counts_from_the_rule_list_in_its_package(tmp_path):
    d = packaged(tmp_path, json.dumps(inspect_doc(("versioning_disabled", ["KSI-RPL-ABO"], ["aws_s3_bucket"]))))
    assert (d["ksis_compared"], d["ksis_total"]) == (1, 6)


@pytest.mark.parametrize("rules", [None, "not json", "{}"])
def test_a_package_without_a_readable_rule_list_reports_no_count_and_still_runs(tmp_path, rules):
    d = packaged(tmp_path, rules)
    assert d["status"] == "converged" and "ksis_compared" not in d and "ksis_total" not in d


def test_both_builds_of_the_package_carry_the_rule_list():
    # Both builds must package the same bytes, or Terraform sees a changed function.
    line = "opa inspect -a policy/ --format json > lambda/policy-rules.json"
    for path in (deploy_workflows.CHECKS, deploy_workflows.SYSTEM):
        text = path.read_text()
        assert text.count(line) == 1, path.name
        assert text.index(line) < text.index("zip-deterministic.sh lambda opa-compliance.zip"), path.name


# The policy input index.js builds for the distribution when CloudFront answers, and when it does not.
CDN_HARNESS = HARNESS.split("const { buildRuntimeSignal }")[0] + r"""
const { buildRuntimeSignal } = require(process.argv[1]);
const seen = [];
const cf = { send: async () => {
  if (process.argv[3] === 'fail') throw Object.assign(new Error('x'), { name: 'ServiceUnavailable' });
  return { DistributionConfig: { DefaultCacheBehavior: { ViewerProtocolPolicy: 'redirect-to-https' }, ViewerCertificate: { MinimumProtocolVersion: 'TLSv1.2_2021' } } };
} };
const policy = { evaluate: (i) => { seen.push(i.resource); return [{ result: { compliant: true, violations: [] } }]; } };
buildRuntimeSignal(JSON.parse(process.argv[2]), null, cf, null, policy, 'v', 'arn:aws:lambda:us-east-2:000000000000:function:f')
  .then(() => process.stdout.write(JSON.stringify(seen)));
"""


@pytest.mark.parametrize("answer, unread", [("ok", None), ("fail", ["viewer_protocol_policy", "minimum_protocol_version"])])
def test_a_failed_cloudfront_read_is_declared_unread(answer, unread):
    dist = {"component_id": "d", "type": "cdn_distribution", "attributes": {"id": "E", "tf_type": "aws_cloudfront_distribution"}}
    out = subprocess.run(["node", "-e", CDN_HARNESS, str(MODULE.parent / "index.js"),
                          json.dumps(dict(DEPLOY_SIGNAL, components=[dist])), answer], capture_output=True, text=True, check=True)
    (resource,) = json.loads(out.stdout)
    assert resource.get("read_errors") == unread
