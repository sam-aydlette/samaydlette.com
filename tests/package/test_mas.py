"""The Minimum Assessment Scope (scripts/package/build-mas.py): MAS-CSO-IIR, -FLO, -MDI, -TPR.

INVENTORY is what the Terraform in this repository would put in the inventory, built with the inventory's own code from
every resource block in both stacks. So a new resource with no place in the scope, flow or metadata entry fails here,
in the pull request, and not in a deploy that has already applied it.
"""

import copy
import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INFRA = REPO / "infrastructure"
NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mas = _load("build_mas", "package/build-mas.py")
inv = _load("collect_inventory_mas", "system/collect-inventory.py")
INPUTS = json.loads(mas.INPUTS.read_text())
CLASSIFICATION = json.loads(mas.CLASSIFICATION.read_text())
TPR = json.loads(mas.THIRD_PARTY.read_text())
PROFILE = json.loads(mas.SYSTEM_PROFILE.read_text())
TF = {p: p.read_text() for d in (INFRA, INFRA / "bootstrap") for p in sorted(d.glob("*.tf"))}

# Off (enable_route53_logging defaults to false) and in no boundary group, so the boundary-map gate would refuse it first.
OFF = {"aws::log_group::route53_query_log"}


def _terraform_components():
    """The bootstrap stack's data blocks are left out: they read what a stack already has (build_bootstrap_components)."""
    state = [{"address": f"{t}.{n}", "type": t, "name": n, "mode": "data" if kind == "data" else "managed", "values": {}}
             for path, text in TF.items() for kind, t, n in re.findall(r'^(resource|data) "(\w+)" "(\w+)"', text, re.M)
             if kind == "resource" or path.parent == INFRA]
    return inv.build_cloud_components({"values": {"root_module": {"resources": state}}}, {})


def _inventory():
    out = _terraform_components() + inv.build_external_components()
    for cid, ctype in (("aws::account::primary", "account"), ("npm::a@1.0.0", "npm_package"),
                       ("pypi::b@1.0.0", "pypi_package"), ("html::index.html", "html_artifact")):
        out.append({"component_id": cid, "type": ctype, "attributes": {}})
        inv.apply_mas_defaults(out[-1])
    return [c for c in out if c["component_id"] not in OFF]


INVENTORY = _inventory()


def build(components=INVENTORY, inputs=INPUTS, classification=CLASSIFICATION, tpr=TPR):
    return mas.build({"signal_id": "s", "components": components}, inputs, classification, tpr, PROFILE, NOW, "0" * 40)


def with_component(cid, ctype):
    c = {"component_id": cid, "type": ctype, "attributes": {}}
    inv.apply_mas_defaults(c)
    return INVENTORY + [c]


# --- the repository's own scope --------------------------------------------------------

def test_every_resource_in_the_terraform_has_a_place_in_the_scope():
    doc, problems = build()
    assert problems == []
    assert {r["component"] for r in doc["information_resources"]} == {c["component_id"] for c in INVENTORY}
    assert {"aws::object_store::cloudtrail", "aws::iam_role::publish", "aws::iam_user::operator"} <= {
        r["component"] for r in doc["information_resources"]}


def test_every_component_seen_live_has_a_place_in_the_scope():
    """The live AWS account, as the independent corroboration last collected it."""
    live = json.loads((REPO / "docs" / "boundary" / "corroboration.json").read_text())["agree"]
    assert live and set(live) <= {c["component_id"] for c in INVENTORY}


def test_every_type_the_inventory_can_give_a_component_has_a_category():
    for ctype in set(inv.TYPE_BY_TF_TYPE.values()):
        c = {"component_id": "x", "type": ctype}
        inv.apply_mas_defaults(c)
        assert mas.category_problem(c["security_category"]) is None, ctype


# --- a gap stops the build -------------------------------------------------------------

def test_a_component_with_no_place_in_the_scope_fails():
    _, problems = build(with_component("aws::kv_table_of_something::new", "iam_group"))
    assert problems == ["aws::kv_table_of_something::new (iam_group) has no place in the scope: no set or boundary group holds it"]


def test_a_boundary_group_that_says_no_reason_for_its_scope_fails():
    inputs = copy.deepcopy(INPUTS)
    del inputs["sets"]["audit"]
    assert any("in the set audit, which says no reason" in p for p in build(inputs=inputs)[1])


def test_an_exclusion_without_a_reason_fails():
    inputs = copy.deepcopy(INPUTS)
    inputs["excluded"][0]["reason"] = " "
    assert any("excluded resource" in p for p in build(inputs=inputs)[1])


def test_a_flow_to_something_that_does_not_exist_fails():
    c = copy.deepcopy(CLASSIFICATION)
    c["flows"].append({"id": "Z", "label": "ghost", "path": [{"component": "aws::function::opa_compliance"}, {"component": "aws::function::ghost"}]})
    assert build(classification=c)[1] == ["flow Z names aws::function::ghost, which does not exist"]


def test_a_resource_with_no_security_category_fails():
    comps = copy.deepcopy(INVENTORY)
    comps[0]["security_category"] = dict.fromkeys(mas.OBJECTIVES, "not-applicable")  # what an unknown type is given
    assert any(p.startswith(f"{comps[0]['component_id']} has no security category") for p in build(comps)[1])
    del comps[0]["security_category"]
    assert any(p.startswith(f"{comps[0]['component_id']} has no security category") for p in build(comps)[1])


def test_a_flow_with_no_security_category_fails():
    c = copy.deepcopy(CLASSIFICATION)
    c["flows"].append({"id": "Z", "label": "actors only", "path": [{"declared": "operator"}, {"declared": "public"}]})
    assert build(classification=c)[1] == ["flow Z has no security category: no endpoint has one"]


@pytest.mark.parametrize("cid,ctype", [("aws::log_group::silk_new", "log_group"), ("aws::secrets_manager::silk_key", "secrets_manager")])
def test_a_data_store_or_log_with_no_metadata_entry_fails(cid, ctype):
    problems = build(with_component(cid, ctype))[1]
    assert f"{cid} ({ctype}) has no metadata entry in data/minimum-assessment-scope.json" in problems
    assert f"{cid} ({ctype}) is on no flow and gives no reason" in problems


def test_no_data_store_type_is_excused_from_having_a_flow():
    assert not set(INPUTS["no_flow"]) & set(INPUTS["data_store_types"])


@pytest.mark.parametrize("ctype", ["iam_role", "iam_user", "kms_key"])
def test_an_identity_or_key_must_give_its_own_reason_for_being_on_no_flow(ctype):
    """One reason for a whole type hid the plan role, the read-only user's key and the signing keys."""
    cid = f"aws::{ctype}::silk_new"
    assert f"{cid} ({ctype}) is on no flow and gives no reason" in build(with_component(cid, ctype))[1]


def test_nothing_on_a_flow_also_gives_a_reason_for_being_on_none():
    doc, _ = build()
    on = {r["component"] for r in doc["information_resources"] if "flows" in r}
    assert not on & set(INPUTS["no_flow"])
    assert "aws::iam_user::read_only" in on


@pytest.mark.parametrize("cid", ["ext::jsdelivr", "leveraged::AGENCYAMAZONEW"])
def test_a_third_party_resource_with_no_record_fails(cid):
    tpr = copy.deepcopy(TPR)
    del tpr["leveraged" if cid.startswith("leveraged") else "components"][cid.removeprefix("leveraged::")]
    assert build(tpr=tpr)[1] == [f"{cid} has no third-party record in data/third-party-components.json"]


@pytest.mark.parametrize("field", mas.TPR_FIELDS)
def test_a_third_party_record_without_one_of_the_rules_fields_fails(field):
    tpr = copy.deepcopy(TPR)
    tpr["components"]["ext::cisa-kev"][field] = ""
    assert build(tpr=tpr)[1] == [f"ext::cisa-kev's third-party record lacks {field}"]


def test_a_gap_writes_nothing_and_fails_the_step(tmp_path, capsys):
    (tmp_path / "signal.json").write_text(json.dumps({"signal_id": "s", "components": with_component("aws::log_group::silk_new", "log_group")}))
    out = tmp_path / "out.json"
    with pytest.raises(SystemExit) as e:
        mas.main(["--ksi-signal", str(tmp_path / "signal.json"), "--output", str(out), "--md-output", str(tmp_path / "out.md")])
    assert e.value.code not in (0, None) and not out.exists()
    assert "aws::log_group::silk_new" in capsys.readouterr().err


def test_an_empty_or_unreadable_inventory_fails(tmp_path):
    assert "the inventory has no components" in build([])[1]
    with pytest.raises(SystemExit, match="cannot read"):
        mas.main(["--ksi-signal", str(tmp_path / "absent.json")])


# --- categories ------------------------------------------------------------------------

def test_a_flow_takes_the_highest_category_of_its_endpoints():
    comps = {i: {"component_id": i, "security_category": dict(zip(mas.OBJECTIVES, c, strict=True))}
             for i, c in (("a", ("low", "high", "not-applicable")), ("b", ("moderate", "low", "not-applicable")))}
    got, _, problems = mas.flows({"declared": [], "flows": [{"id": "F", "label": "f", "path": [{"component": "a"}, {"component": "b"}]}]}, comps)
    assert problems == []
    assert got[0]["security_category"] == {"confidentiality": "moderate", "integrity": "high", "availability": "not-applicable"}


def test_the_categories_and_level_are_the_recorded_ones():
    doc, _ = build()
    recorded = {c["component_id"]: c["security_category"] for c in INVENTORY}
    assert all(r["security_category"] == recorded[r["component"]] for r in doc["information_resources"])
    assert doc["impact_level"] == PROFILE["impact_level_canonical"]


# --- drafts are labeled ----------------------------------------------------------------

def test_an_undecided_record_is_published_as_a_draft_and_only_a_full_decision_changes_that():
    tpr = copy.deepcopy(TPR)
    rec = tpr["components"]["ext::cisa-kev"]
    for by, on, status in ((None, None, mas.DRAFT), ("Operator", None, mas.DRAFT), (None, "2026-12-23", mas.DRAFT), ("Operator", "2026-12-23", "decided")):
        rec["decided_by"], rec["decided_on"] = by, on
        doc, problems = build(tpr=tpr)
        assert problems == []
        assert next(t for t in doc["third_party_information_resources"] if t["id"] == "ext::cisa-kev")["status"] == status
        assert f"({status})" in mas.render_markdown(doc)


def test_each_part_of_the_scope_inputs_is_a_draft_until_decided():
    undecided = {"decided_by": None, "decided_on": None}
    decided = {"decided_by": "Operator", "decided_on": "2026-12-23"}
    for scope, details in ((undecided, decided), (decided, undecided)):
        doc, _ = build(inputs={**INPUTS, "decisions": {"scope": scope, "details": details}})
        want = [mas.DRAFT if x is undecided else "decided" for x in (scope, details)]
        assert [doc["inputs_status"][k] for k in ("customer_data_and_reasons", "metadata_and_exclusions")] == want
        md = mas.render_markdown(doc)
        assert f"**Customer data definition and reasons:** {want[0]}" in md and f"**Metadata and exclusions:** {want[1]}" in md


# --- the scope starts from the data ----------------------------------------------------

def test_every_resource_has_one_of_the_operators_reasons():
    doc, _ = build()
    because = {r["component"]: r["in_scope_because"] for r in doc["information_resources"]}
    assert set(because.values()) == set(INPUTS["reasons"])
    for cid in ("aws::cdn_distribution::website", "aws::api_gateway::silk_reeling", "aws::function::silk_reeling",
                "aws::identity_provider::silk_reeling", "aws::object_store::logs", "aws::log_group::silk_apigw"):
        assert because[cid] == "handles-data", cid
    assert because["html::index.html"] == "shares-address"
    assert because["aws::account::primary"] == because["ext::github-repo"] == "could-change"


def test_a_reason_the_operator_did_not_set_fails():
    inputs = copy.deepcopy(INPUTS)
    inputs["sets"]["audit"]["reason"] = "because"
    assert any("in the set audit, which says no reason" in p for p in build(inputs=inputs)[1])
    inputs = copy.deepcopy(INPUTS)
    inputs["other_resources"][0]["reason"] = "because"
    assert build(inputs=inputs)[1] == ["other resource 'The operator' gives no reason"]


def test_the_customer_data_is_stated_as_a_stand_in():
    doc, _ = build()
    assert "No federal customer data exists" in doc["customer_data"]["statement"]
    assert doc["customer_data"]["statement"] in mas.render_markdown(doc)


def test_no_component_is_categorized_above_the_system():
    """The system's category is the highest of its parts, so a part above it means one of the two is wrong."""
    for c in INVENTORY:
        for o in mas.OBJECTIVES:
            assert mas.LEVELS.index(c["security_category"][o]) <= mas.LEVELS.index(PROFILE["fips_199"][o]), (c["component_id"], o)


# --- the inputs are true ---------------------------------------------------------------

def _tf_block(rtype, name):
    return next(m.group(1) for t in TF.values() for m in [re.search(rf'^resource "{rtype}" "{name}" \{{(.*?)^\}}', t, re.S | re.M)] if m)


def test_the_retention_stated_is_the_terraforms():
    seen = 0
    for cid, m in INPUTS["metadata"].items():
        days = m.get("retention_days")
        if not days:
            continue
        _, ctype, name = cid.split("::")
        if ctype == "log_group":
            real = {"current": int(re.search(r"retention_in_days\s*=\s*(\d+)", _tf_block("aws_cloudwatch_log_group", name)).group(1))}
        elif ctype == "message_queue":
            real = {"current": int(re.search(r"message_retention_seconds\s*=\s*(\d+)", _tf_block("aws_sqs_queue", name)).group(1)) // 86400}
        else:
            block = _tf_block("aws_s3_bucket_lifecycle_configuration", name)
            current = re.search(r"\n\s*expiration\s*\{\s*days\s*=\s*(\d+)", block)
            real = {**({"current": int(current.group(1))} if current else {}),
                    "noncurrent": int(re.search(r"noncurrent_days\s*=\s*(\d+)", block).group(1))}
        assert days == real, cid
        assert all(str(d) in m["retention"] for d in days.values()), cid
        seen += 1
    assert seen == 9


def _csp_hosts(text):
    csps = re.findall(r"content_security_policy\s*=\s*join\((.*?)\]\)", text, re.S)
    assert csps
    return {h for c in csps + re.findall(r"silk_reeling_mediapipe\s*=\s*join\((.*?)\]\)", text, re.S)
            for h in re.findall(r"https://([^/\s\"']+)", c)}


def _unplaced(hosts):
    known = {re.sub(r"^https://([^/]+).*", r"\1", c["native_id"]) for c in inv.build_external_components()}
    known |= {h for e in INPUTS["excluded"] for h in e.get("hosts", [])}
    known.add("${local.silk_reeling_cognito_domain}")  # aws::identity_provider::silk_reeling
    return hosts - known


def test_every_host_the_site_and_app_may_load_from_is_in_scope_or_excluded():
    text = TF[INFRA / "bootstrap" / "cloudfront.tf"]
    hosts = _csp_hosts(text)
    assert {"cdn.jsdelivr.net", "storage.googleapis.com", "ochelli.com"} <= hosts
    assert _unplaced(hosts) == set()
    bad = text.replace("https://ochelli.com", "https://unplaced.example", 1)
    assert _unplaced(_csp_hosts(bad)) == {"unplaced.example"}
