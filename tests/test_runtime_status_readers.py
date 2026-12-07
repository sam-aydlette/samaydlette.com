"""Live status readers for compute and operations resources (VDR-TFR-MVX).

infrastructure/lambda/status.js reads each inventoried function, log group,
alarm, schedule, topic, queue, table, API and user pool through an injected
`call`, so it runs here under plain node with a fake AWS. The rules that judge
the facts are tested in infrastructure/policy/runtime_status_test.rego.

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
const [inv, responses, account] = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const calls = [];
console.warn = () => {};
readStatuses(inv, async (region, svc, op, params) => {
  calls.push({ region, svc, op, params });
  const r = responses[`${svc}.${op}`];
  if (!r) throw Object.assign(new Error('denied'), { name: 'AccessDenied' });
  return r;
}, account).then((out) => console.log(JSON.stringify({ inputs: out.map((o) => o.input), calls })));
"""


def read(responses, inventory=INVENTORY):
    r = subprocess.run(["node", "-e", RUNNER, str(LAMBDA / "status.js")],
                       input=json.dumps([inventory, responses, ACCOUNT]),
                       capture_output=True, text=True, check=True)
    out = json.loads(r.stdout)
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


# --- the role grants what the reader calls, and nothing more -----------------

IAM_SERVICE = {"lambda": "lambda", "logs": "logs", "cloudwatch": "cloudwatch", "events": "events", "sns": "sns",
               "sqs": "sqs", "dynamodb": "dynamodb", "cognito": "cognito-idp"}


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
