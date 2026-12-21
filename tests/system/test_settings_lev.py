"""Settings LEV (method REQ-LEV-9 to REQ-LEV-12, conformance T75-T83): a finding
with no advisory is likely exploitable unless its check's record says what an
attacker must already have, that can be resolved, and nothing upstream already
gives it to them."""
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
import _rules  # noqa: E402
import _triage  # noqa: E402

spec = importlib.util.spec_from_file_location("vdr_settings", REPO / "scripts" / "package" / "build-vdr-report.py")
vdr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vdr)

NOW = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
TODAY = NOW.date()


def _record(pre, review="2027-12-15"):
    return {"precondition": pre, "justification": "j", "decided_by": "Sam Aydlette",
            "decided_on": "2026-12-15", "review_by": review}


def _write(tmp_path, records):
    p = tmp_path / "check-records.json"
    p.write_text(json.dumps({"records": records}))
    return p


# --- the register --------------------------------------------------------------------

def test_the_committed_register_loads_and_every_record_is_in_force_with_a_known_precondition():
    recs = vdr.load_check_records(today=TODAY)
    assert recs
    for check_id, r in recs.items():
        assert r["precondition"] in vdr.PRECONDITIONS, check_id
        assert r["in_force"] and r["decided_by"] and r["review_by"] > r["decided_on"], check_id


def test_a_record_past_review_by_is_kept_but_not_in_force(tmp_path):
    """T78: a lapsed record decides nothing; the finding falls back to LEV."""
    recs = vdr.load_check_records(_write(tmp_path, {"C1": _record("credential", review="2026-12-01")}), today=TODAY)
    assert recs["C1"]["in_force"] is False and "has passed" in recs["C1"]["state"]
    facts = vdr.setting_facts({"tool_id": "C1"}, "aws::x", {"components": {}}, recs)
    assert facts["precondition"] is None


@pytest.mark.parametrize("bad", [{"precondition": "physical"}, {"decided_by": ""}, {"review_by": "next year"}])
def test_a_malformed_record_fails_the_build(tmp_path, bad):
    with pytest.raises(SystemExit):
        vdr.load_check_records(_write(tmp_path, {"C1": {**_record("credential"), **bad}}), today=TODAY)


# --- what a precondition is checked against -----------------------------------------

INV = {"components": {
    "aws::object_store::b": {"type": "object_store", "attributes": {"held_by": ["aws::iam_role::r", "aws::object_store::b"]}},
    "aws::iam_role::r": {"type": "iam_role", "attributes": {"held_by": ["aws::function::f"]}},
    "aws::object_store::unheld": {"type": "object_store", "attributes": {}},
    "aws::account::primary": {"type": "account", "attributes": {"identities": ["aws::iam_role::r", "aws::account::primary"]}},
}}


def test_credential_reads_the_holders_and_never_the_component_itself():
    assert vdr.setting_upstream("credential", "aws::object_store::b", INV) == ["aws::iam_role::r"]


def test_holders_the_inventory_does_not_record_are_unresolved():
    """T81."""
    assert vdr.setting_upstream("credential", "aws::object_store::unheld", INV) is None


def test_account_reads_every_identity():
    assert vdr.setting_upstream("account", "aws::object_store::b", INV) == ["aws::account::primary", "aws::iam_role::r"]


def test_network_senders_are_not_recorded_so_are_unresolved():
    """T82: with no declared flows, only the floor resolves a network precondition."""
    assert vdr.setting_upstream("network", "aws::object_store::b", INV) is None


def test_a_finding_with_an_advisory_is_not_a_setting():
    assert vdr.setting_facts({"cve": "CVE-2026-1", "tool_id": "x"}, "aws::x", INV, {}) is None


# --- the chain, decided by the policy ------------------------------------------------

def _item(fid, cid, *, setting=None, cve=None, epss=None, irv=False):
    f = {"tracking_id": fid, "tool_id": "C1" if setting else "CVE", "cve": cve,
         "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if cve else None}
    reach = {"observed": irv, "component_id": cid, "is_package": False, "declared": irv}
    clock = {"start_ns": _triage.to_ns(NOW), "first_evaluated_ns": _triage.to_ns(NOW)}
    return vdr.triage_item(f, "finding", pain=_rules.impact_levels()[1], is_kev=False,
                           epss_scores={cve: epss} if cve and epss is not None else {},
                           reach=reach, clock=clock, setting=setting)


def _setting(upstream, pre="credential"):
    return {"check_id": "C1", "record": _record(pre), "precondition": pre, "upstream": upstream, "upstream_lev": []}


def _decide(items):
    calls = []

    def decide(batch):
        calls.append(1)
        return _triage.decide(batch, now=NOW, epss_threshold=0.1, margin_days=0, lev_overrides={})
    ds = vdr.settle_settings(items, decide)
    return {it["id"]: d for it, d in zip(items, ds, strict=True)}, len(calls)


def test_t75_a_credential_setting_with_no_lev_holder_is_nlev_and_publishes_its_record():
    items = [_item("s", "aws::object_store::b", setting=_setting(["aws::iam_role::r"])),
             _item("cve-low", "aws::iam_role::r", cve="CVE-2026-1", epss=0.01, irv=False)]
    ds, _ = _decide(items)
    assert ds["s"]["lev"] is False and ds["s"]["lev_basis"] == "precondition-not-met"
    block = vdr.setting_block(items[0], ds["s"])
    assert block["record"]["precondition"] == "credential" and block["met_by"] is None
    assert block["checked"] == ["aws::iam_role::r"]


def test_t76_a_lev_holder_makes_a_credential_setting_lev_and_the_block_names_it():
    items = [_item("s", "aws::object_store::b", setting=_setting(["aws::function::f"])),
             _item("cve-hot", "aws::function::f", cve="CVE-2026-2", epss=0.9)]
    ds, _ = _decide(items)
    assert ds["s"]["lev"] is True and ds["s"]["lev_basis"] == "precondition-met"
    assert vdr.setting_block(items[0], ds["s"])["met_by"] == {"finding": "cve-hot"}


def test_a_chain_settles_through_a_setting_that_is_itself_nlev():
    """s1 is held by r, whose only finding (s2) is a setting nothing upstream makes
    LEV: s2 is NLEV, so s1 is too. Settled in two evaluations."""
    items = [_item("s1", "aws::object_store::b", setting=_setting(["aws::iam_role::r"])),
             _item("s2", "aws::iam_role::r", setting=_setting([]))]
    ds, calls = _decide(items)
    assert ds["s2"]["lev"] is False
    assert ds["s1"]["lev"] is False and ds["s1"]["lev_basis"] == "precondition-not-met"
    assert calls == 2


def test_t82_findings_that_meet_each_others_precondition_only_in_a_cycle_are_nlev():
    """Each assumes the attacker already has what the other would give; with no
    foothold behind either, neither is likely (REQ-LEV-11, revised 2026-12-15)."""
    items = [_item("a", "aws::x::a", setting=_setting(["aws::x::b"])),
             _item("b", "aws::x::b", setting=_setting(["aws::x::a"]))]
    ds, _ = _decide(items)
    assert ds["a"]["lev"] is False and ds["b"]["lev"] is False
    assert ds["a"]["lev_basis"] == "precondition-not-met"


def test_t82_a_cycle_with_a_foothold_behind_it_is_lev():
    """The same cycle, with a likely-exploited CVE on a holder of a: both LEV."""
    items = [_item("a", "aws::x::a", setting=_setting(["aws::x::b", "aws::x::c"])),
             _item("b", "aws::x::b", setting=_setting(["aws::x::a"])),
             _item("hot", "aws::x::c", cve="CVE-2026-4", epss=0.9)]
    ds, _ = _decide(items)
    assert ds["a"]["lev"] is True and ds["b"]["lev"] is True
    assert vdr.setting_block(items[1], ds["b"])["met_by"] == {"finding": "a"}


def test_a_false_positive_upstream_meets_nothing():
    items = [_item("s", "aws::object_store::b", setting=_setting(["aws::iam_role::r"])),
             _item("fp", "aws::iam_role::r", setting=_setting(None))]
    items[1]["check_decision"] = {"disposition": "false-positive", "decision_id": "DEC-999",
                                  "record": {"decided_by": "x", "decided_on": "2026-12-01", "review_by": "2027-12-01"}}
    ds, _ = _decide(items)
    assert ds["fp"]["disposition"] == "false-positive"
    assert ds["s"]["lev"] is False


def test_with_no_settings_the_policy_runs_once():
    ds, calls = _decide([_item("c", "aws::x", cve="CVE-2026-3", epss=0.5)])
    assert calls == 1 and ds["c"]["lev_basis"] == "prediction"




def test_t77_a_check_with_no_record_is_lev_and_listed_as_a_coverage_gap():
    s = {"check_id": "C9", "record": None, "precondition": None, "upstream": None, "upstream_lev": []}
    items = [_item("s", "aws::x", setting=s)]
    ds, _ = _decide(items)
    assert ds["s"]["lev"] is True and ds["s"]["lev_basis"] == "no-check-record"
    assert vdr.setting_block(items[0], ds["s"])["record"] == "not recorded"
    assert vdr.settings_without_record(items) == ["C9"]


def test_t78_a_record_past_review_by_leaves_the_finding_lev(tmp_path):
    recs = vdr.load_check_records(_write(tmp_path, {"C1": _record("credential", review="2026-12-01")}), today=TODAY)
    s = vdr.setting_facts({"tool_id": "C1"}, "aws::object_store::b", INV, recs)
    ds, _ = _decide([_item("s", "aws::object_store::b", setting=s)])
    assert ds["s"]["lev_basis"] == "no-check-record"


def test_t79_a_network_setting_on_a_reachable_component_is_the_floor_and_no_override_clears_it():
    items = [_item("s", "aws::cdn", setting=_setting([], pre="network"), irv=True)]
    override = {"O1": {"advisory": "C1", "selector": "*", "lev": False, "review_by": "2027-12-15",
                       "justification": "j", "decided_by": "x", "decided_on": "2026-12-15"}}
    d = _triage.decide(items, now=NOW, epss_threshold=0.1, margin_days=0, lev_overrides=override)[0]
    assert d["lev"] is True and d["lev_basis"] == "floor-network-precondition"


def test_t80_a_network_setting_inside_with_no_recorded_senders_is_lev():
    """The inventory records no senders, so an unreachable network setting is
    unresolved: LEV. The NLEV half of T80 needs declared flows."""
    s = vdr.setting_facts({"tool_id": "C1"}, "aws::object_store::b", INV, {"C1": {**_record("network"),
                                                                                    "in_force": True, "state": "in force"}})
    ds, _ = _decide([_item("s", "aws::object_store::b", setting=s, irv=False)])
    assert ds["s"]["lev"] is True and ds["s"]["lev_basis"] == "precondition-unresolved"


def test_t81_holders_that_cannot_be_resolved_are_lev():
    s = vdr.setting_facts({"tool_id": "C1"}, "aws::object_store::unheld", INV,
                          {"C1": {**_record("credential"), "in_force": True, "state": "in force"}})
    ds, _ = _decide([_item("s", "aws::object_store::unheld", setting=s)])
    assert ds["s"]["lev"] is True and ds["s"]["lev_basis"] == "precondition-unresolved"


def test_t83_observed_exploitation_of_a_setting_is_lev():
    item = _item("s", "aws::object_store::b", setting=_setting([]))
    item["exploitation"] = "active"
    ds, _ = _decide([item])
    assert ds["s"]["lev"] is True and ds["s"]["lev_basis"] == "exploitation-observed"
