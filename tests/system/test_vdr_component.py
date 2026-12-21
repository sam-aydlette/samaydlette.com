"""Each published VDR finding names the inventory component it affects, or none.

The boundary map places findings on components, so a wrong attribution is a false
statement about a specific resource. Resolution must be exact or not happen.
"""

import importlib.util
import json
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vdr_c", REPO / "scripts" / "package" / "build-vdr-report.py")
vdr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vdr)

SIGNAL = {"components": [
    {"component_id": "aws::object_store::logs", "type": "object_store", "native_id": "arn:aws:s3:::example-logs",
     "resource_type": "AWS::S3::Bucket", "attributes": {"tf_type": "aws_s3_bucket", "tf_name": "logs"}},
    {"component_id": "aws::audit_log_trail::management", "type": "audit_log_trail", "native_id": "trail",
     "attributes": {"tf_type": "aws_cloudtrail", "tf_name": "management"}},
    {"component_id": "npm::yaml@1.10.3", "type": "npm_package", "global_id": {"purl": "pkg:npm/yaml@1.10.3"},
     "attributes": {"name": "yaml"}},
    {"component_id": "aws::iam_group::operators", "type": "iam_group", "native_id": "arn:aws:iam::ACCOUNT:group/ops",
     "attributes": {"tf_type": "aws_iam_group", "tf_name": "operators", "policies": [
         {"tf_address": "aws_iam_group_policy.operators_s3_bucket"}]}},
    {"component_id": "aws::iam_role::deploy", "type": "iam_role", "native_id": "arn:aws:iam::ACCOUNT:role/deploy",
     "attributes": {"tf_type": "aws_iam_role", "tf_name": "deploy", "policies": [
         {"tf_address": 'aws_iam_role_policy_attachment.legacy["Legacy-One"]',
          "policy_arn": "arn:aws:iam::ACCOUNT:policy/Legacy-One"}]}},
    {"component_id": "aws::cdn_distribution::website", "type": "cdn_distribution", "native_id": "arn:aws:cloudfront::ACCOUNT:distribution/E1",
     "attributes": {"tf_type": "aws_cloudfront_distribution", "tf_name": "website", "aliases": ["example.com", "www.example.com"]}},
    {"component_id": "html::research/page.html", "type": "html_artifact", "attributes": {"path": "research/page.html"}},
    {"component_id": "aws::account::primary", "type": "account", "native_id": "arn:aws:iam::ACCOUNT:root",
     "attributes": {"aliases": ["AWS::::Account:ACCOUNT"]}},
]}


def resolve(resource):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "ksi-signal.json"
        p.write_text(json.dumps(SIGNAL))
        return vdr.resolve_component({"resource": resource}, vdr.build_component_index(p), vdr.tf_components_of(p))


def test_exact_identifier():
    assert resolve("arn:aws:s3:::example-logs") == "aws::object_store::logs"


def test_terraform_address_and_its_sub_resources():
    assert resolve("aws_s3_bucket.logs") == "aws::object_store::logs"
    assert resolve("aws_s3_bucket_server_side_encryption_configuration.logs") == "aws::object_store::logs"
    assert resolve("aws_cloudtrail.management") == "aws::audit_log_trail::management"


def test_package_style_resources_use_containment():
    assert resolve("npm:yaml") == "npm::yaml@1.10.3"


def test_file_level_findings_stay_unattributed():
    assert resolve(".checkov.yaml") is None
    assert resolve("infrastructure/logging.tf") is None
    assert resolve("aws_s3_bucket.nonexistent") is None


def test_a_policy_finding_lands_on_the_principal_that_carries_it():
    assert resolve("aws_iam_group_policy.operators_s3_bucket") == "aws::iam_group::operators"
    # Checkov names a for_each resource without its key; Security Hub names the managed policy.
    assert resolve("aws_iam_role_policy_attachment.legacy") == "aws::iam_role::deploy"
    assert resolve("arn:aws:iam::123456789012:policy/Legacy-One") == "aws::iam_role::deploy"


def test_a_policy_no_principal_carries_stays_unattributed():
    assert resolve("aws_iam_group_policy.someone_elses") is None
    assert resolve("arn:aws:iam::123456789012:policy/Unattached") is None


def test_account_level_findings_land_on_the_account():
    assert resolve("AWS::::Account:123456789012") == "aws::account::primary"
    assert resolve("arn:aws:iam::123456789012:root") == "aws::account::primary"


def test_a_url_lands_on_its_page_else_on_what_serves_its_host():
    assert resolve("https://example.com/research/page.html") == "html::research/page.html"
    assert resolve("https://example.com") == "aws::cdn_distribution::website"
    assert resolve("https://www.example.com/") == "aws::cdn_distribution::website"
    assert resolve("https://elsewhere.example.org/") is None
    # A served domain is keyed for URL hosts only, so containment matching of
    # other resources can never land on the distribution through it.
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "ksi-signal.json"
        p.write_text(json.dumps(SIGNAL))
        index = vdr.build_component_index(p)
    assert "host:example.com" in index and "example.com" not in index


def test_a_malformed_url_names_nothing_and_does_not_stop_the_build():
    assert resolve("http://[::1/x") is None
