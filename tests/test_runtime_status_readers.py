"""Live status readers for inventoried resources (VDR-TFR-MVX).

infrastructure/lambda/status.js reads each inventoried function, log group,
alarm, schedule, topic, queue, table, API, user pool, KMS key, certificate,
hosted zone and trail through an injected `call`, so it runs here under plain
node with a fake AWS. The rules that judge the facts are tested in
infrastructure/policy/runtime_status_test.rego.

The second half keeps the Lambda role and the reader in step: every operation
index.js may perform is granted, and the status grant holds nothing else.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
LAMBDA = REPO / "infrastructure" / "lambda"
ACCOUNT = "123456789012"

node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


def comp(type_, id_, native, **attrs):
    return {"component_id": f"{type_}::{id_}", "type": type_, "native_id": native,
            "attributes": {"id": id_, "region": "us-east-2", "tf_name": id_, **attrs}}


INVENTORY = [
    comp("message_queue", "https://sqs.us-east-2.amazonaws.com/ACCOUNT/app-dlq",
         "arn:aws:sqs:us-east-2:ACCOUNT:app-dlq", tf_type="aws_sqs_queue"),
    comp("function", "app-fn", "arn:aws:lambda:us-east-2:ACCOUNT:function:app-fn",
         tf_type="aws_lambda_function", runtime="nodejs22.x"),
    comp("kv_table", "app-lock", "arn:aws:dynamodb:us-east-2:ACCOUNT:table/app-lock", tf_type="aws_dynamodb_table"),
    comp("identity_provider", "pool-1", "arn:aws:cognito-idp:us-east-2:ACCOUNT:userpool/pool-1",
         tf_type="aws_cognito_user_pool"),
    comp("object_store", "bucket", "arn:aws:s3:::bucket"),
]

NOW = "2026-12-07T00:00:00Z"

SECURITY = [
    comp("kms_key", "k-sym", "arn:aws:kms:us-east-2:ACCOUNT:key/k-sym", tf_type="aws_kms_key"),
    comp("kms_key", "k-sign", "arn:aws:kms:us-east-1:ACCOUNT:key/k-sign", tf_type="aws_kms_key", region="us-east-1"),
    comp("tls_certificate", "cert", "arn:aws:acm:us-east-1:ACCOUNT:certificate/cert",
         tf_type="aws_acm_certificate", region="us-east-1"),
    {"component_id": "dns_zone::Z1", "type": "dns_zone", "native_id": "arn:aws:route53:::hostedzone/Z1",
     "attributes": {"id": "Z1", "tf_type": "aws_route53_zone", "tf_name": "website"}},
    comp("audit_log_trail", "trail", "arn:aws:cloudtrail:us-east-2:ACCOUNT:trail/app-trail", tf_type="aws_cloudtrail"),
]

SECURITY_RESPONSES = {
    "kms.DescribeKey": {"KeyMetadata": {"KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT",
                                        "CreationDate": "2026-06-10T00:00:00Z"}},
    "kms.GetKeyRotationStatus": {"KeyRotationEnabled": True},
    "kms.ListResourceTags": {"Tags": [{"TagKey": "Owner", "TagValue": "x"}]},
    "acm.DescribeCertificate": {"Certificate": {"Status": "ISSUED", "RenewalEligibility": "ELIGIBLE",
                                                "NotAfter": "2027-04-29T23:59:59Z"}},
    "acm.ListTagsForCertificate": {"Tags": [{"Key": "Owner", "Value": "x"}]},
    "route53.GetDNSSEC": {"Status": {"ServeSignature": "SIGNING"}, "KeySigningKeys": [{"Status": "ACTIVE"}]},
    "route53.ListTagsForResource": {"ResourceTagSet": {"Tags": [{"Key": "Owner", "Value": "x"}]}},
    "cloudtrail.GetTrailStatus": {"IsLogging": True},
    "cloudtrail.GetTrail": {"Trail": {"IsMultiRegionTrail": True, "LogFileValidationEnabled": True}},
    "cloudtrail.ListTags": {"ResourceTagList": [{"TagsList": [{"Key": "Owner", "Value": "x"}]}]},
}

# The fake AWS: {"service.Operation": response}; a missing key raises AccessDenied.
HEALTHY = {
    "lambda.GetFunctionConfiguration": {"FunctionName": "app-fn", "State": "Active", "LastUpdateStatus": "Successful",
                                        "Runtime": "nodejs22.x",
                                        "DeadLetterConfig": {"TargetArn": f"arn:aws:sqs:us-east-2:{ACCOUNT}:app-dlq"}},
    "lambda.ListTags": {"Tags": {"Owner": "x"}},
    "sqs.GetQueueAttributes": {"Attributes": {"SqsManagedSseEnabled": "true", "ApproximateNumberOfMessages": "3"}},
    "sqs.ListQueueTags": {"Tags": {"Owner": "x"}},
    "dynamodb.DescribeTable": {"Table": {"TableStatus": "ACTIVE"}},
    "dynamodb.DescribeContinuousBackups": {"ContinuousBackupsDescription": {
        "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}},
    "cognito.DescribeUserPool": {"UserPool": {"MfaConfiguration": "ON", "DeletionProtection": "ACTIVE",
                                              "UserPoolTags": {"Owner": "x"}}},
}

RUNNER = """
const { readStatuses } = require(process.argv[1]);
const [inv, responses, account, now] = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const calls = [];
console.warn = () => {};
readStatuses(inv, async (region, svc, op, params) => {
  calls.push({ region, svc, op, params });
  const r = responses[`${svc}.${op}`];
  if (!r) throw Object.assign(new Error('denied'), { name: 'AccessDenied' });
  return r;
}, account, new Date(now)).then((out) => console.log(JSON.stringify({ inputs: out.map((o) => o.input), calls })));
"""


def run(responses, inventory):
    r = subprocess.run(["node", "-e", RUNNER, str(LAMBDA / "status.js")],
                       input=json.dumps([inventory, responses, ACCOUNT, NOW]),
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def read(responses, inventory=INVENTORY):
    out = run(responses, inventory)
    return {i["type"]: i for i in out["inputs"]}, out["calls"]


@node
def test_healthy_resources_read_as_facts():
    inputs, _ = read(HEALTHY)
    assert set(inputs) == {"aws_lambda_function", "aws_sqs_queue", "aws_dynamodb_table", "aws_cognito_user_pool"}
    fn = inputs["aws_lambda_function"]
    assert (fn["state"], fn["runtime"], fn["expected_runtime"], fn["read_errors"]) == \
        ("Active", "nodejs22.x", "nodejs22.x", [])
    assert inputs["aws_dynamodb_table"]["sse_status"] is None
    assert inputs["aws_cognito_user_pool"]["deletion_protection"] == "ACTIVE"


@node
def test_a_queue_a_function_names_is_its_dead_letter_queue():
    """Functions are read first, so the queue knows it is a dead-letter queue
    even when the inventory lists it before the function."""
    q = read(HEALTHY)[0]["aws_sqs_queue"]
    assert (q["dead_letter_for"], q["messages"], q["encrypted"]) == (["app-fn"], 3, True)


@node
def test_the_account_placeholder_is_filled_before_calling():
    _, calls = read(HEALTHY)
    urls = [c["params"]["QueueUrl"] for c in calls if c["op"] == "GetQueueAttributes"]
    arns = [c["params"]["FunctionName"] for c in calls if c["op"] == "GetFunctionConfiguration"]
    assert urls == [f"https://sqs.us-east-2.amazonaws.com/{ACCOUNT}/app-dlq"]
    assert arns == [f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:app-fn"]
    assert all(c["region"] == "us-east-2" for c in calls)


@node
def test_a_failed_read_is_unassessed_not_a_finding():
    responses = {k: v for k, v in HEALTHY.items() if k != "dynamodb.DescribeContinuousBackups"}
    responses.pop("cognito.DescribeUserPool")
    inputs, _ = read(responses)
    assert inputs["aws_dynamodb_table"]["read_errors"] == ["backups"]
    assert "pitr_status" not in inputs["aws_dynamodb_table"]
    assert inputs["aws_cognito_user_pool"]["read_errors"] == ["mfa", "deletion_protection", "tags"]


@node
def test_components_without_a_reader_are_skipped():
    inputs, calls = read(HEALTHY)
    assert "aws_s3_bucket" not in inputs and not any(c["svc"] == "s3" for c in calls)


@node
def test_keys_certificate_zone_and_trail_read_as_facts():
    out = run(SECURITY_RESPONSES, SECURITY)
    by = {i["name"]: i for i in out["inputs"]}
    assert (by["k-sym"]["key_state"], by["k-sym"]["rotation_enabled"], by["k-sym"]["age_days"]) == \
        ("Enabled", True, 180)
    assert by["k-sym"]["tags"] == {"Owner": "x"}
    assert (by["cert"]["status"], by["cert"]["days_to_expiry"], by["cert"]["renewal_eligibility"]) == \
        ("ISSUED", 143, "ELIGIBLE")
    assert (by["website"]["serve_signature"], by["website"]["ksk_statuses"]) == ("SIGNING", ["ACTIVE"])
    trail = by["trail"]
    assert (trail["is_logging"], trail["latest_delivery_error"], trail["multi_region"],
            trail["log_file_validation"], trail["read_errors"]) == (True, "", True, True, [])
    regions = {(c["svc"], c["region"]) for c in out["calls"]}
    assert ("acm", "us-east-1") in regions and ("cloudtrail", "us-east-2") in regions


@node
def test_an_asymmetric_key_is_not_asked_about_rotation():
    responses = dict(SECURITY_RESPONSES)
    responses["kms.DescribeKey"] = {"KeyMetadata": {"KeyState": "Enabled", "KeySpec": "ECC_NIST_P256",
                                                    "CreationDate": "2025-12-01T00:00:00Z"}}
    responses.pop("kms.GetKeyRotationStatus")
    out = run(responses, SECURITY[1:2])
    key = out["inputs"][0]
    assert (key["key_spec"], key["age_days"], key["read_errors"]) == ("ECC_NIST_P256", 371, [])
    assert "rotation_enabled" not in key
    assert not any(c["op"] == "GetKeyRotationStatus" for c in out["calls"])


@node
def test_an_unreadable_trail_is_unassessed():
    responses = {k: v for k, v in SECURITY_RESPONSES.items() if not k.startswith("cloudtrail.")}
    trail = run(responses, SECURITY[4:])["inputs"][0]
    assert trail["read_errors"] == ["status", "config", "tags"]
    assert "is_logging" not in trail


# --- the role grants what the reader calls, and nothing more -----------------

IAM_SERVICE = {"lambda": "lambda", "logs": "logs", "cloudwatch": "cloudwatch", "events": "events", "sns": "sns",
               "sqs": "sqs", "dynamodb": "dynamodb", "cognito": "cognito-idp", "kms": "kms", "acm": "acm",
               "route53": "route53", "cloudtrail": "cloudtrail"}


def _operations():
    """{service: {operation}} from index.js's STATUS_OPERATIONS table."""
    text = (LAMBDA / "index.js").read_text()
    table = text[text.index("const STATUS_OPERATIONS"):text.index("function statusCaller")]
    ops = {}
    for svc, body in re.findall(r"^\s{4}(\w+): \[\w+, \{(.*?)\}\]", table, re.S | re.M):
        ops[svc] = set(re.findall(r"(\w+): \w+Command", body))
    return ops


def _role_policy():
    text = (REPO / "infrastructure" / "main.tf").read_text()
    m = re.search(r'resource "aws_iam_role_policy" "lambda_opa" \{(.*?)\n\}', text, re.S)
    assert m, "aws_iam_role_policy.lambda_opa not found"
    return m.group(1)


def test_every_status_operation_is_granted():
    policy = _role_policy()
    ops = _operations()
    assert set(ops) == set(IAM_SERVICE) | {"apigatewayv2"}
    for svc, names in ops.items():
        for op in names:
            action = "apigateway:GET" if svc == "apigatewayv2" else f"{IAM_SERVICE[svc]}:{op}"
            assert f'"{action}"' in policy, f"{action} is called by status.js but not granted"


def test_the_status_grant_holds_only_status_reads():
    policy = _role_policy()
    start = policy.index("# Live status of the compute and operations resources")
    block = policy[start:]
    granted = set(re.findall(r'"([a-z0-9-]+:[A-Za-z]+)"', block))
    expected = {"apigateway:GET"} | {f"{IAM_SERVICE[s]}:{op}" for s, ops in _operations().items()
                                     if s != "apigatewayv2" for op in ops}
    assert granted == expected
    assert not any(re.match(r"\w+:(Put|Create|Delete|Update|Tag|Untag|Set|Send|Purge|Invoke)", a) for a in granted)
