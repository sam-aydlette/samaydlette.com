"""The impact model's three layers (REQ-PAI-1, REQ-PAI-7, REQ-PAI-8; T84, T87-T89):
the band from the CVSS base score, the method's default combining table, the
scale mapping by number of agencies, and criticality inherited along access."""
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vdr_impact", REPO / "scripts" / "package" / "build-vdr-report.py")
vdr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vdr)
CFG, _ = vdr.load_pain_config()

CRIT_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# --- CVSS v3.1 base score (FIRST specification) -----------------------------------------------

@pytest.mark.parametrize(("vector", "score"), [
    (CRIT_98, 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # FIRST example: reflected XSS
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
])
def test_base_score_matches_the_specification(vector, score):
    assert vdr.cvss3_base_score(vector) == score


@pytest.mark.parametrize("vector", [None, "", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                    "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_no_score_without_a_complete_v3_vector(vector):
    assert vdr.cvss3_base_score(vector) is None


# --- REQ-PAI-7: the band and its source -------------------------------------------------------

def test_the_band_comes_from_the_base_score():
    assert vdr.severity_band({"cvss_vector": CRIT_98, "severity": "LOW"}, CFG) == ("Critical", "cvss-base-score", 9.8)


def test_with_no_score_the_scanners_severity_sets_the_band():
    assert vdr.severity_band({"severity": "medium"}, CFG) == ("Medium", "scanner-severity", None)


@pytest.mark.parametrize("finding", [{}, {"severity": "SURPRISING"}])
def test_with_neither_the_band_is_critical(finding):
    assert vdr.severity_band(finding, CFG) == ("Critical", "none", None)


# --- REQ-PAI-1: combining table and scale mapping --------------------------------------------

def _rate(tier, scope, vector=CRIT_98, data="internal"):
    cls = {"data_sensitivity": data, "mission_criticality": tier, "agency_scope": scope}
    return vdr.impact_basis({"cvss_vector": vector, "_classification": cls}, {}, CFG)


def test_t84_a_component_that_serves_no_agency_is_n0():
    assert _rate("critical", "none")["rating"] == "N0"


@pytest.mark.parametrize(("tier", "scope", "rating"), [
    ("critical", "multi", "N5"), ("critical", "single", "N4"),
    ("high", "multi", "N4"), ("high", "single", "N3"),
    ("moderate", "multi", "N2"), ("low", "multi", "N1"),
])
def test_a_98_flaw_moves_down_one_band_per_tier(tier, scope, rating):
    assert _rate(tier, scope)["rating"] == rating


def test_pii_rates_a_low_component_as_critical():
    b = _rate("low", "multi", data="pii")
    assert b["tier"] == "critical" and b["rating"] == "N5"


def test_the_basis_names_every_input():
    assert _rate("moderate", "multi") == {"band": "Critical", "band_source": "cvss-base-score", "base_score": 9.8,
                                           "tier": "moderate", "tier_basis": {"declared": "moderate"},
                                           "agencies": "many", "initial": "Medium",
                                           "rating": "N2"}


# --- REQ-PAI-8: criticality follows access until judged --------------------------------------

def _comp(cid, tier, judged=None, held_by=(), data="internal"):
    cls = {"data_sensitivity": data, "mission_criticality": tier, "agency_scope": "multi"}
    if judged:
        cls["criticality_judged_by"] = judged
    return {"component_id": cid, "attributes": {"classification": cls, "held_by": list(held_by)}}


def _signal(tmp_path, comps):
    p = tmp_path / "ksi-signal.json"
    p.write_text(json.dumps({"components": comps}))
    return str(p)


def test_t87_a_role_a_critical_function_holds_keeps_its_own_tier_and_is_not_queued(tmp_path):
    """Being acted on raises nothing: the function can act on the role, the role
    can act on nothing more critical."""
    comps = [_comp("aws::iam_role::r", "low", held_by=["aws::function::f"]),
             _comp("aws::function::f", "critical", judged="isso")]
    path = _signal(tmp_path, comps)
    inv = vdr.load_inventory(path)
    b = vdr.impact_basis({"cvss_vector": CRIT_98, "_classification": inv["classes"]["aws::iam_role::r"]}, {}, CFG)
    assert b["tier"] == "low" and b["tier_basis"] == {"declared": "low"} and b["rating"] == "N1"
    assert vdr.criticality_queue(path) == []


def test_t88_a_judgment_does_not_lower_a_job_below_the_role_it_holds(tmp_path):
    comps = [_comp("ci::job::build", "low", judged="isso"),
             _comp("aws::iam_role::deploy", "critical", judged="isso", held_by=["ci::job::build"])]
    path = _signal(tmp_path, comps)
    inv = vdr.load_inventory(path)
    b = vdr.impact_basis({"cvss_vector": CRIT_98, "_classification": inv["classes"]["ci::job::build"]}, {}, CFG)
    assert b["tier"] == "critical" and b["tier_basis"] == {"declared": "low", "raised_by": ["aws::iam_role::deploy"]}
    assert vdr.criticality_queue(path) == []


def test_t89_an_unjudged_build_job_holding_a_critical_role_is_rated_critical_and_queued(tmp_path):
    """The job holds access to the role: the role's held_by names the job."""
    comps = [_comp("ci::job::build", "low"),
             _comp("aws::iam_role::deploy", "critical", judged="isso", held_by=["ci::job::build"])]
    path = _signal(tmp_path, comps)
    inv = vdr.load_inventory(path)
    b = vdr.impact_basis({"cvss_vector": CRIT_98, "_classification": inv["classes"]["ci::job::build"]}, {}, CFG)
    assert b["tier"] == "critical" and b["tier_basis"]["raised_by"] == ["aws::iam_role::deploy"]
    assert b["rating"] == "N5"
    assert vdr.criticality_queue(path) == [{"component_id": "ci::job::build", "tier": "critical",
                                            "raised_by": ["aws::iam_role::deploy"]}]


def test_blast_radius_follows_every_step():
    """A job that can take a role that can change a PII pool reaches the pool."""
    comps = [_comp("job", "low"), _comp("role", "moderate", judged="isso", held_by=["job"]),
             _comp("pool", "moderate", judged="isso", data="pii", held_by=["role"])]
    assert vdr.blast_radius(comps) == {"job": ("critical", ["pool"]), "role": ("critical", ["pool"])}


def test_a_declared_tier_above_the_floor_stands():
    comps = [_comp("a", "critical", judged="isso"), _comp("b", "moderate", judged="isso", held_by=["a"])]
    assert vdr.blast_radius(comps) == {}


def test_a_less_critical_component_acted_on_changes_nothing(tmp_path):
    comps = [_comp("a", "moderate", held_by=["b"]), _comp("b", "low", judged="isso")]
    assert vdr.criticality_queue(_signal(tmp_path, comps)) == []


def test_pii_on_what_a_component_can_act_on_raises_it_to_critical(tmp_path):
    comps = [_comp("pool", "moderate", judged="isso", data="pii", held_by=["fn"]), _comp("fn", "moderate")]
    assert vdr.criticality_queue(_signal(tmp_path, comps)) == [
        {"component_id": "fn", "tier": "critical", "raised_by": ["pool"]}]


def test_t61_a_98_flaw_on_a_moderate_component_serving_one_agency_is_n2():
    b = _rate("moderate", "single")
    assert b["initial"] == "Medium" and b["rating"] == "N2"
