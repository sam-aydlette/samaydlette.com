"""Live status readers for inventoried resources (VDR-TFR-MVX).

infrastructure/lambda/status.js reads each inventoried function, log group,
alarm, schedule, topic, queue, table, API, user pool, KMS key, certificate,
hosted zone, trail, IAM principal and policy, the account and the security
services through an injected `call`, so it runs here under plain node with a
fake AWS. The rules that judge the facts are tested in
infrastructure/policy/runtime_status_test.rego and runtime_status_iam_test.rego.

The second half keeps the Lambda role and the reader in step: every operation
index.js may perform is granted, and the status grant holds nothing else.
"""
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
LAMBDA = REPO / "infrastructure" / "lambda"
ACCOUNT = "123456789012"

sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
_spec = importlib.util.spec_from_file_location("bks", REPO / "scripts" / "system" / "collect-inventory.py")
bks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bks)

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


# --- IAM, the account and the security services -------------------------------

TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                 "Principal": {"Service": "lambda.amazonaws.com"}}]}
INLINE = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                                                  "Resource": f"arn:aws:s3:::b-{ACCOUNT}/*"}]}


def encoded(doc):
    """A policy as IAM returns it: URL-encoded JSON, here reformatted on purpose."""
    return urllib.parse.quote(json.dumps(doc, indent=3))


IDENTITY = [
    comp("iam_role", "fn-role", "arn:aws:iam::ACCOUNT:role/fn-role", tf_type="aws_iam_role", role_name="fn-role",
         trust_policy_sha256=bks.policy_sha256(TRUST),
         policies=[{"tf_address": "a.b", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]),
    {"component_id": "iam_policy::fn", "type": "iam_policy", "native_id": "iam-role-policy::fn-role/fn-policy",
     "attributes": {"tf_type": "aws_iam_role_policy", "tf_name": "fn", "attached_to_role": "fn-role",
                    "policy_name": "fn-policy", "policy_document_sha256": bks.policy_sha256(INLINE)}},
    comp("iam_user", "dev", "arn:aws:iam::ACCOUNT:user/dev", tf_type="aws_iam_user"),
    comp("iam_group", "ops", "arn:aws:iam::ACCOUNT:group/ops", tf_type="aws_iam_group",
         policies=[{"tf_address": "aws_iam_group_policy.x"},
                   {"tf_address": "y", "policy_arn": "arn:aws:iam::ACCOUNT:policy/Custom"}]),
    {"component_id": "account::primary", "type": "account", "native_id": "arn:aws:iam::ACCOUNT:root",
     "attributes": {}},
    comp("security_hub", "hub", "arn:aws:securityhub:us-east-2:ACCOUNT:hub/default",
         tf_type="aws_securityhub_account"),
]

IDENTITY_RESPONSES = {
    "iam.GetRole": {"Role": {"AssumeRolePolicyDocument": encoded(TRUST), "Tags": [{"Key": "Owner", "Value": "x"}]}},
    "iam.ListRolePolicies": {"PolicyNames": ["fn-policy"]},
    "iam.ListAttachedRolePolicies": {"AttachedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]},
    "iam.GetRolePolicy": {"PolicyDocument": encoded(INLINE)},
    "iam.GetUser": {"User": {"Tags": []}},
    "iam.ListUserPolicies": {"PolicyNames": []},
    "iam.ListAttachedUserPolicies": {"AttachedPolicies": []},
    "iam.ListMFADevices": {"MFADevices": [{}]},
    "iam.ListAccessKeys": {"AccessKeyMetadata": [
        {"AccessKeyId": "KEY-ID-ONE", "Status": "Active", "CreateDate": "2026-09-07T12:00:00Z"},
        {"AccessKeyId": "KEY-ID-TWO", "Status": "Inactive", "CreateDate": "2025-01-01T00:00:00Z"}]},
    "iam.ListGroupPolicies": {"PolicyNames": ["inline-1"]},
    "iam.ListAttachedGroupPolicies": {"AttachedPolicies": [{"PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/Custom"}]},
    "iam.GetAccountSummary": {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
    "iam.GetAccountPasswordPolicy": {"PasswordPolicy": {"MinimumPasswordLength": 14}},
    "securityhub.DescribeHub": {"HubArn": "arn"},
    "securityhub.GetEnabledStandards": {"StandardsSubscriptions": [{"StandardsStatus": "READY"}]},
}

# GetLoginProfile has no entry: the fake answers NoSuchEntity, as IAM does for a
# user without a console password.
NO_ENTITY_RUNNER = RUNNER.replace(
    "if (!r) throw Object.assign(new Error('denied'), { name: 'AccessDenied' });",
    "if (!r) throw Object.assign(new Error('none'), "
    "{ name: op === 'GetLoginProfile' ? 'NoSuchEntityException' : 'AccessDenied' });")


def run_identity(responses, inventory=IDENTITY):
    r = subprocess.run(["node", "-e", NO_ENTITY_RUNNER, str(LAMBDA / "status.js")],
                       input=json.dumps([inventory, responses, ACCOUNT, NOW]),
                       capture_output=True, text=True, check=True)
    return {i["type"]: i for i in json.loads(r.stdout)["inputs"]}


@node
def test_iam_account_and_hub_read_as_facts():
    by = run_identity(IDENTITY_RESPONSES)
    role = by["aws_iam_role"]
    assert role["trust_policy_sha256"] == role["expected_trust_policy_sha256"]
    assert [role[k] for k in ("unlisted_inline_policies", "missing_inline_policies",
                              "unlisted_managed_policies", "missing_managed_policies")] == [[], [], [], []]
    pol = by["aws_iam_role_policy"]
    assert pol["policy_sha256"] == pol["expected_policy_sha256"]
    user = by["aws_iam_user"]
    assert (user["console_access"], user["mfa_devices"], user["direct_policies"], user["read_errors"]) == \
        (False, 1, [], [])
    grp = by["aws_iam_group"]
    assert (grp["inline_policy_count"], grp["expected_inline_policy_count"], grp["unlisted_managed_policies"]) == \
        (1, 1, [])
    acct = by["aws_account"]
    assert (acct["root_mfa_enabled"], acct["root_access_keys"], acct["password_min_length"]) == (True, 0, 14)
    assert (by["aws_securityhub_account"]["hub_enabled"], by["aws_securityhub_account"]["standards_statuses"]) == \
        (True, ["READY"])


@node
def test_a_changed_policy_and_an_extra_one_are_seen():
    responses = dict(IDENTITY_RESPONSES)
    changed = json.loads(json.dumps(INLINE))
    changed["Statement"][0]["Action"] = ["s3:GetObject", "s3:PutObject"]
    responses["iam.GetRolePolicy"] = {"PolicyDocument": encoded(changed)}
    responses["iam.ListRolePolicies"] = {"PolicyNames": ["fn-policy", "added-by-hand"]}
    by = run_identity(responses)
    assert by["aws_iam_role_policy"]["policy_sha256"] != by["aws_iam_role_policy"]["expected_policy_sha256"]
    assert by["aws_iam_role"]["unlisted_inline_policies"] == ["added-by-hand"]


@node
def test_policy_names_are_compared_without_the_account():
    """A customer-managed policy's ARN is compared redacted, and reported by name."""
    responses = dict(IDENTITY_RESPONSES)
    responses["iam.ListAttachedGroupPolicies"] = {"AttachedPolicies": [
        {"PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/Custom"}, {"PolicyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}]}
    grp = run_identity(responses)["aws_iam_group"]
    assert (grp["unlisted_managed_policies"], grp["missing_managed_policies"]) == (["IAMFullAccess"], [])


KEY_FACTS = ("active_access_keys", "inactive_access_keys", "oldest_active_key_days")


@node
def test_access_keys_are_counted_and_aged_without_their_ids():
    user = run_identity(IDENTITY_RESPONSES)["aws_iam_user"]
    assert [user[k] for k in KEY_FACTS] == [1, 1, 90]  # the inactive key's age does not count
    assert "KEY-ID" not in json.dumps(user)


@node
@pytest.mark.parametrize("keys, facts", [
    ([], [0, 0, None]),
    # The oldest of two; then one without a date, which makes the oldest unknown.
    ([{"Status": "Active", "CreateDate": "2026-12-01T00:00:00Z"},
      {"Status": "Active", "CreateDate": "2026-08-29T00:00:00Z"}], [2, 0, 100]),
    ([{"Status": "Active", "CreateDate": "2026-12-01T00:00:00Z"}, {"Status": "Active"}], [2, 0, None]),
    # A state this reader does not know counts as active.
    ([{"Status": "SomethingNew", "CreateDate": "2026-08-29T00:00:00Z"}], [1, 0, 100]),
])
def test_access_key_counts_and_oldest_age(keys, facts):
    user = run_identity({**IDENTITY_RESPONSES, "iam.ListAccessKeys": {"AccessKeyMetadata": keys}})["aws_iam_user"]
    assert [user[k] for k in KEY_FACTS] == facts


@node
@pytest.mark.parametrize("answer", [None, {}])
def test_unreadable_access_keys_are_unassessed(answer):
    responses = {k: v for k, v in IDENTITY_RESPONSES.items() if k != "iam.ListAccessKeys"}
    if answer is not None:
        responses["iam.ListAccessKeys"] = answer
    user = run_identity(responses)["aws_iam_user"]
    assert user["read_errors"] == ["access_keys"]
    assert not set(KEY_FACTS) & set(user)


@node
def test_an_unreadable_account_is_unassessed():
    responses = {k: v for k, v in IDENTITY_RESPONSES.items() if not k.startswith("iam.GetAccount")}
    acct = run_identity(responses)["aws_account"]
    assert acct["read_errors"] == ["root", "password_policy"]


# --- the role grants what the reader calls, and nothing more -----------------

IAM_SERVICE = {"lambda": "lambda", "logs": "logs", "cloudwatch": "cloudwatch", "events": "events", "sns": "sns",
               "sqs": "sqs", "dynamodb": "dynamodb", "cognito": "cognito-idp", "kms": "kms", "acm": "acm",
               "route53": "route53", "cloudtrail": "cloudtrail", "iam": "iam",
               "accessanalyzer": "access-analyzer", "guardduty": "guardduty", "securityhub": "securityhub"}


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
