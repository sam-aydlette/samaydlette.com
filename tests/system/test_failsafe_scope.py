"""Fail-safe classification and agency scope (REQ-PAI-3, REQ-PAI-4, REQ-PAI-6; T44)."""
import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vdr", REPO / "scripts" / "package" / "build-vdr-report.py")
vdr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vdr)
CFG, _ = vdr.load_pain_config()
TOTAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_failsafe_is_multi_agency_mission_critical():
    fs = vdr._FAILSAFE_CLASSIFICATION
    assert fs["agency_scope"] == "multi" and fs["mission_criticality"] == "critical"


def test_t44_missing_scope_is_many_agencies():
    assert vdr.agencies({"data_sensitivity": "internal"}) == "many"


def test_declared_single_scope_is_one_agency():
    assert vdr.agencies({"agency_scope": "single"}) == "one"


def test_unresolved_debilitating_finding_reaches_n5():
    """The fail-safe classification (critical, many agencies) meets a 9.8 flaw at the top of the scale."""
    f = {"cvss_vector": TOTAL, "_classification": vdr._FAILSAFE_CLASSIFICATION}
    assert vdr.assign_pain(f, {}, CFG) == "N5"


def test_methodology_names_the_default_tables():
    src = (REPO / "scripts" / "package" / "build-vdr-report.py").read_text()
    assert '"pain_classifier": "method-default-tables",' in src
    assert "PAIN_CLASSIFIER_DEVIATION" not in src


def test_the_report_labels_agency_scope_as_simulated():
    """The multi-agency scope is a demonstration value, never a claim of agency
    customers, so the published methodology must say so."""
    assert vdr.AGENCY_SCOPE_NOTE.startswith("SIMULATED:")
    assert "No agency uses this offering" in vdr.AGENCY_SCOPE_NOTE
    src = (REPO / "scripts" / "package" / "build-vdr-report.py").read_text()
    assert '"agency_scope": AGENCY_SCOPE_NOTE,' in src
