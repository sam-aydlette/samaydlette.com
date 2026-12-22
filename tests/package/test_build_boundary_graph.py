"""The boundary map is built from the inventory, the classification and the system's resource references.

Pure-function tests over a synthetic three-component system. Account numbers use the
AWS documentation example (this repo is public).
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("bbg", REPO / "scripts" / "package" / "build-boundary-graph.py")
assert spec and spec.loader
bbg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bbg)
_cspec = importlib.util.spec_from_file_location("collect_references", REPO / "scripts" / "system" / "collect-references.py")
assert _cspec and _cspec.loader
refs = importlib.util.module_from_spec(_cspec)
_cspec.loader.exec_module(refs)


def handoff(signal, states):
    """What the system hands the package, as a file would carry it."""
    return json.loads(json.dumps(refs.collect(signal["components"], states)))


ACCOUNT = "123456789012"
FN_ARN = f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:app"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/app-role"
BUCKET_ARN = "arn:aws:s3:::app-bucket"
RULE_ARN = f"arn:aws:events:us-east-2:{ACCOUNT}:rule/app-schedule"

SIGNAL = {
    "signal_id": "sig-1",
    "components": [
        {"component_id": "aws::function::app", "type": "function", "native_id": FN_ARN,
         "attributes": {"tf_address": "aws_lambda_function.app", "function_name": "app", "region": "us-east-2",
                        "classification": {"archetype": "app-tier", "internet_reachable": True, "owner": "x"}}},
        {"component_id": "aws::iam_role::app", "type": "iam_role", "native_id": ROLE_ARN,
         "attributes": {"tf_address": "aws_iam_role.app"}},
        {"component_id": "aws::object_store::data", "type": "object_store", "native_id": BUCKET_ARN,
         "attributes": {"tf_address": "aws_s3_bucket.data"}},
        {"component_id": "aws::event_schedule::app", "type": "event_schedule", "native_id": RULE_ARN,
         "attributes": {"tf_address": "aws_cloudwatch_event_rule.app"}},
        {"component_id": "pkg:npm/left-pad", "type": "npm_package", "native_id": "x"},
    ],
}
TAGS = {k: "x" for k in ("DataSensitivity", "MissionCriticality", "InternetReachable", "AgencyScope", "OwnerRole", "Archetype")}
STATE = {"values": {"root_module": {"resources": [
    {"address": "aws_lambda_function.app", "type": "aws_lambda_function", "mode": "managed",
     "values": {"arn": FN_ARN, "function_name": "app", "role": ROLE_ARN, "tags_all": TAGS}},
    {"address": "aws_iam_role.app", "type": "aws_iam_role", "mode": "managed",
     "values": {"arn": ROLE_ARN, "name": "app-role", "tags_all": {},
                "inline_policy": [{"policy": json.dumps({"Statement": [{"Resource": f"{BUCKET_ARN}/*"}]})}]}},
    {"address": "aws_s3_bucket.data", "type": "aws_s3_bucket", "mode": "managed",
     "values": {"arn": BUCKET_ARN, "bucket": "app-bucket", "tags_all": TAGS}},
    {"address": "aws_cloudwatch_event_rule.app", "type": "aws_cloudwatch_event_rule", "mode": "managed",
     "values": {"arn": RULE_ARN, "name": "app-schedule", "tags_all": TAGS}},
    # A connector: links the schedule to the function it invokes.
    {"address": "aws_cloudwatch_event_target.app", "type": "aws_cloudwatch_event_target", "mode": "managed",
     "values": {"rule": "app-schedule", "arn": FN_ARN}},
    # Not a connector and not a component: must not link what it mentions.
    {"address": "data.aws_iam_policy_document.x", "type": "aws_iam_policy_document", "mode": "data",
     "values": {"json": json.dumps({"Resource": [FN_ARN, BUCKET_ARN]})}},
]}}}
CLASSIFICATION = {
    "zones": [{"key": "system", "label": "System", "boundary": True}, {"key": "outside", "label": "Outside"}],
    "groups": [
        {"key": "app", "zone": "system", "label": "App", "match": ["aws::function::*", "aws::iam_role::*", "aws::event_schedule::*"]},
    ],
    "declared": [{"key": "users", "label": "Users", "zone": "outside", "kind": "actor", "why": "They use it."}],
    "flows": [
        {"id": "A", "label": "Users → app", "path": [{"declared": "users"}, {"component": "aws::function::*"}]},
        {"id": "B", "label": "App → missing", "path": [{"component": "aws::function::app"}, {"component": "aws::queue::gone"}]},
    ],
}
VDR = {"findings": [{"component_id": "aws::function::app", "is_blocking": True, "current_disposition": "open"}]}


def build(**overrides):
    args = dict(signal=SIGNAL, classification=CLASSIFICATION, offering={}, vdr=VDR,
                trust_root_plan={"status": "changes_pending", "changes": [{"address": "aws_iam_role.app", "actions": ["update"]}]},
                commit="c", now="2026-09-28T00:00:00+00:00")
    states = overrides.pop("states", [STATE])
    args.update(overrides)
    args.setdefault("references", handoff(args["signal"], states))
    return bbg.build(**args)


def node(graph, cid):
    return next(n for n in graph["nodes"] if n["id"] == cid)


def edge_pairs(graph):
    return {(e["source"], e["target"]) for e in graph["edges"]}


def test_nodes_are_boundary_components_plus_declared_nodes():
    ids = {n["id"] for n in build()["nodes"]}
    assert "pkg:npm/left-pad" not in ids
    assert {"aws::function::app", "aws::object_store::data", "declared:users"} <= ids


def test_a_component_no_rule_places_is_unclassified():
    g = build()
    assert g["unclassified"] == ["aws::object_store::data"]
    assert node(g, "aws::object_store::data")["zone"] == "unclassified"
    assert g["health"]["unclassified"] == 1


def test_edges_follow_references_including_inside_policy_documents():
    pairs = edge_pairs(build())
    assert ("aws::function::app", "aws::iam_role::app") in pairs  # the function's role attribute
    assert ("aws::iam_role::app", "aws::object_store::data") in pairs  # a bucket ARN inside the inline policy


def test_connectors_link_what_they_name_and_nothing_else_does():
    pairs = edge_pairs(build())
    assert ("aws::event_schedule::app", "aws::function::app") in pairs  # via the event target
    # the policy-document data source mentions both, but is not a connector
    assert ("aws::function::app", "aws::object_store::data") not in pairs


def test_flows_resolve_against_real_nodes_and_report_unmatched_endpoints():
    flows = {f["id"]: f for f in build()["flows"]}
    assert flows["A"]["hops"] == [["declared:users", "aws::function::app"]]
    assert flows["B"]["unmatched_endpoints"] == ["aws::queue::gone"]


def test_flags_findings_and_public_classification_only():
    g = build()
    role = node(g, "aws::iam_role::app")
    assert "untagged" in role["flags"] and "change pending apply" in role["flags"]
    fn = node(g, "aws::function::app")
    assert fn["findings"] == {"total": 1, "open": 1, "blocking": 1, "kev": 0}
    assert fn["classification"] == {"archetype": "app-tier", "internet_reachable": True}  # no owner


def test_published_map_carries_no_arn_or_account_id():
    text = json.dumps(build())
    assert "arn:aws" not in text and ACCOUNT not in text


def test_the_hand_off_carries_no_state_value():
    # A secret, an ARN and an account number in state reach neither the hand-off nor the map.
    state = json.loads(json.dumps(STATE))
    state["values"]["root_module"]["resources"][0]["values"]["environment"] = [{"variables": {"TOKEN": "s3cr3t-value"}}]
    text = json.dumps(handoff(SIGNAL, [state]))
    assert "s3cr3t-value" not in text and "arn:aws" not in text and ACCOUNT not in text


def _run_collector(tmp_path, components, state):
    (tmp_path / "inventory.json").write_text(json.dumps({"components": components}))
    if state is not None:
        (tmp_path / "state.json").write_text(state)
    out = tmp_path / "references.json"
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "system" / "collect-references.py"),
                        "--state", str(tmp_path / "state.json"), "--inventory", str(tmp_path / "inventory.json"),
                        "--output", str(out)], capture_output=True, text=True)
    return r, out


def test_the_collector_writes_the_hand_off(tmp_path):
    r, out = _run_collector(tmp_path, SIGNAL["components"], json.dumps(STATE))
    assert r.returncode == 0, r.stderr
    assert json.loads(out.read_text()) == handoff(SIGNAL, [STATE])


@pytest.mark.parametrize("state", [None, "", '{"values": {"password": "s3cr3t-value"'])
def test_a_state_that_cannot_be_read_stops_the_collector_and_is_never_quoted(tmp_path, state):
    r, out = _run_collector(tmp_path, SIGNAL["components"], state)
    assert r.returncode == 1 and not out.exists()
    assert "s3cr3t-value" not in r.stdout + r.stderr


def test_a_name_that_would_leak_an_address_stops_the_collector(tmp_path):
    comps = [{"component_id": "aws::function::x", "type": "function", "native_id": "x", "attributes": {"name": "a@example.com"}}]
    r, out = _run_collector(tmp_path, comps, json.dumps(STATE))
    assert r.returncode == 1 and not out.exists()
    assert "email address" in r.stderr and "a@example.com" not in r.stderr


def test_a_component_the_hand_off_does_not_describe_stops_the_map():
    stale = handoff(SIGNAL, [STATE])
    del stale["components"]["aws::iam_role::app"]
    with pytest.raises(SystemExit, match="aws::iam_role::app"):
        build(references=stale)


def test_shared_names_are_not_evidence_of_a_reference():
    # Two components that share a name (a bucket and a zone both called
    # "shared-name") must not be linked through a resource that mentions it.
    signal = {"components": [
        {"component_id": "aws::object_store::a", "type": "object_store", "native_id": "arn:aws:s3:::shared-name",
         "attributes": {"tf_address": "aws_s3_bucket.a", "name": "shared-name"}},
        {"component_id": "aws::dns_zone::b", "type": "dns_zone", "native_id": "zone-b",
         "attributes": {"tf_address": "aws_route53_zone.b", "name": "shared-name"}},
        {"component_id": "aws::tls_certificate::c", "type": "tls_certificate", "native_id": "cert-c",
         "attributes": {"tf_address": "aws_acm_certificate.c"}},
    ]}
    state = {"values": {"root_module": {"resources": [
        {"address": "aws_acm_certificate.c", "type": "aws_acm_certificate", "mode": "managed", "values": {"domain_name": "shared-name"}},
    ]}}}
    g = build(signal=signal, states=[state], vdr=None, trust_root_plan=None)
    assert not any(e["source"] == "aws::tls_certificate::c" for e in g["edges"])


def test_every_pending_trust_root_change_counts_even_off_the_map():
    # A group's inline policy is not an inventory component, so no node carries
    # its flag; it is still a pending trust-root change and must be counted.
    plan = {"status": "changes_pending", "changes": [
        {"address": "aws_iam_role.app", "actions": ["update"]},
        {"address": "aws_iam_group_policy.operators", "actions": ["create"]},
    ]}
    g = build(trust_root_plan=plan)
    assert g["health"]["pending_trust_root_changes"] == 2
    assert g["trust_root_changes"] == [
        {"address": "aws_iam_group_policy.operators", "actions": ["create"], "component": None},
        {"address": "aws_iam_role.app", "actions": ["update"], "component": "aws::iam_role::app"},
    ]


# ---------------------------------------------------------------------------
# Connections the independent corroboration (RAMPART on TAP) found missing.

def _graph(components, resources):
    signal = {"signal_id": "s", "components": components}
    classification = {"zones": [{"key": "system", "label": "S", "boundary": True}],
                      "groups": [{"key": "g", "zone": "system", "label": "G", "match": ["aws::*"]}], "declared": [], "flows": []}
    return bbg.build(signal=signal, classification=classification,
                     references=handoff(signal, [{"values": {"root_module": {"resources": resources}}}]),
                     offering={}, vdr=None, trust_root_plan=None, commit="c", now="2026-10-01T00:00:00+00:00")


def res(address, values, mode="managed"):
    return {"address": address, "type": address.split(".")[-2] if mode == "data" else address.split(".")[0], "mode": mode, "values": values}


def test_a_type_hint_settles_a_name_two_components_share():
    rule_arn, fn_arn = f"arn:aws:events:us-east-2:{ACCOUNT}:rule/job", f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:job"
    comps = [{"component_id": "aws::event_schedule::job", "type": "event_schedule", "native_id": rule_arn,
              "attributes": {"tf_address": "aws_cloudwatch_event_rule.job"}},
             {"component_id": "aws::function::job", "type": "function", "native_id": fn_arn,
              "attributes": {"tf_address": "aws_lambda_function.job"}}]
    g = _graph(comps, [res("aws_cloudwatch_event_rule.job", {"arn": rule_arn, "name": "samaydlette-job"}),
                       res("aws_lambda_function.job", {"arn": fn_arn, "function_name": "samaydlette-job"}),
                       # the target names the rule by its (shared) name and the function by ARN
                       res("aws_cloudwatch_event_target.job", {"rule": "samaydlette-job", "arn": fn_arn})])
    assert ("aws::event_schedule::job", "aws::function::job") in edge_pairs(g)


def test_a_resource_another_stack_manages_is_read_from_its_managed_instance():
    cdn_arn, cert_arn = f"arn:aws:cloudfront::{ACCOUNT}:distribution/E1", f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/c1"
    comps = [{"component_id": "aws::cdn_distribution::site", "type": "cdn_distribution", "native_id": cdn_arn,
              "attributes": {"tf_address": "data.aws_cloudfront_distribution.site"}},
             {"component_id": "aws::tls_certificate::site", "type": "tls_certificate", "native_id": cert_arn,
              "attributes": {"tf_address": "aws_acm_certificate.site"}}]
    g = _graph(comps, [res("data.aws_cloudfront_distribution.site", {"arn": cdn_arn, "id": "E1"}, mode="data"),
                       res("aws_cloudfront_distribution.website", {"arn": cdn_arn, "id": "E1",
                           "viewer_certificate": [{"acm_certificate_arn": cert_arn}]}),
                       res("aws_acm_certificate.site", {"arn": cert_arn})])
    assert ("aws::cdn_distribution::site", "aws::tls_certificate::site") in edge_pairs(g)


def test_dns_alias_records_link_the_zone_to_the_distribution_by_domain():
    cdn_arn = f"arn:aws:cloudfront::{ACCOUNT}:distribution/E1"
    comps = [{"component_id": "aws::cdn_distribution::site", "type": "cdn_distribution", "native_id": cdn_arn,
              "attributes": {"tf_address": "aws_cloudfront_distribution.site"}},
             {"component_id": "aws::dns_zone::site", "type": "dns_zone", "native_id": "arn:aws:route53:::hostedzone/ZONE12345",
              "attributes": {"tf_address": "aws_route53_zone.site"}}]
    g = _graph(comps, [res("aws_cloudfront_distribution.site", {"arn": cdn_arn, "domain_name": "d111.cloudfront.net"}),
                       res("aws_route53_zone.site", {"id": "ZONE12345", "name": "example.com"}),
                       res("aws_route53_record.apex", {"zone_id": "ZONE12345", "alias": [{"name": "d111.cloudfront.net"}]})])
    pairs = edge_pairs(g)
    assert ("aws::cdn_distribution::site", "aws::dns_zone::site") in pairs or ("aws::dns_zone::site", "aws::cdn_distribution::site") in pairs


def test_an_issuer_url_names_the_user_pool_it_ends_in():
    comps = [{"component_id": "aws::api_gateway::app", "type": "api_gateway", "native_id": "arn:aws:apigateway:us-east-2::/apis/api12345",
              "attributes": {"tf_address": "aws_apigatewayv2_api.app"}},
             {"component_id": "aws::identity_provider::app", "type": "identity_provider",
              "native_id": f"arn:aws:cognito-idp:us-east-2:{ACCOUNT}:userpool/us-east-2_Pool1",
              "attributes": {"tf_address": "aws_cognito_user_pool.app"}}]
    g = _graph(comps, [res("aws_apigatewayv2_api.app", {"id": "api12345"}),
                       res("aws_cognito_user_pool.app", {"id": "us-east-2_Pool1"}),
                       res("aws_apigatewayv2_authorizer.jwt", {"api_id": "api12345", "jwt_configuration": [
                           {"issuer": "https://cognito-idp.us-east-2.amazonaws.com/us-east-2_Pool1"}]})])
    assert ("aws::api_gateway::app", "aws::identity_provider::app") in edge_pairs(g)


def test_a_superseded_plan_flags_nothing_as_pending():
    plan = {"status": "superseded", "changes": [],
            "changes_at_plan": [{"address": "aws_iam_role.app", "actions": ["update"]}]}
    g = build(trust_root_plan=plan)
    assert g["health"]["pending_trust_root_changes"] == 0 and g["trust_root_changes"] == []
    assert "change pending apply" not in node(g, "aws::iam_role::app")["flags"]
