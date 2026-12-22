"""Significant Change Notifications (scripts/package/build-scn.py): SCN-CSO-INF, SCN-CSO-HRM,
SCN-CSO-HIS, SCN-CSO-NOM, SCN-CSO-ARI and SCN-RTR-NNR."""

import csv
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

REPO = Path(__file__).resolve().parents[2]
FIX = Path(__file__).resolve().parent / "fixtures" / "scn"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


scn = _load("build_scn", "package/build-scn.py")
fs = _load("_fedramp_schema", "package/_fedramp_schema.py")
NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
REGISTER = REPO / "docs" / "scn" / "scn-register.csv"


def row(**over):
    r = {"scn_id": "SCN-TEST-001", "fedramp_id": "x", "assessor_name": "N/A (no assessor)",
         "related_vulnerability": "None", "scn_type": "adaptive", "categorization_rationale": "why",
         "short_description": "a change", "reason_for_change": "because", "customer_impact": "none",
         "plan_and_timeline": "one PR", "sia_reference": "docs/scn/x.md", "new_risks_summary": "none",
         "approver_name": "Operator", "approver_title": "Owner", "status": "Open",
         "date_initiated": "2026-12-01", "date_finished": "", "notify_by": "none"}
    r.update(over)
    return r


@pytest.fixture
def scn_dir(tmp_path):
    for sid in ("SCN-TEST-001", "SCN-TEST-002", "SCN-TEST-003"):
        (tmp_path / f"{sid}-record.md").write_text("# record\n")
    return tmp_path


def build(rows, scn_dir):
    return scn.build(rows, "sig-1", NOW, "abc123", scn_dir)


def test_every_registered_change_is_a_valid_notification():
    """SCN-CSO-INF: each Adaptive and Transformative row, in FedRAMP's schema."""
    rows = scn.read_register(REGISTER)
    doc = scn.build(rows, "sig-1", NOW, "abc123")
    notified = [r for r in rows if r["scn_type"].lower() in ("adaptive", "transformative")]
    assert len(doc["notifications"]) == len(notified) > 0
    assert all(fs.validate(n, "scn") == [] for n in doc["notifications"])
    assert doc["signal_id"] == "sig-1" and doc["fedramp_id"] == scn.fedramp_id(scn.SYSTEM_PROFILE)


def test_a_notification_carries_the_information_the_rule_lists(scn_dir):
    """SCN-CSO-INF's list, and SCN-ADP-NTF's new risks; SCN-CSO-ARI: the full record is linked."""
    [n] = build([row()], scn_dir)["notifications"]
    x = n["providerExtensions"]
    assert (x["fedrampId"], n["assessorName"], n["relatedVulnerability"]) == (scn.fedramp_id(scn.SYSTEM_PROFILE), "N/A (no assessor)", "None")
    assert (n["changeType"], n["changeTypeExplanation"], n["changeDescription"]) == ("Adaptive", "why", "a change")
    assert (n["reason"], n["customerImpact"], n["planAndTimeline"]["summary"]) == ("because", "none", "one PR")
    assert x["approver"] == {"name": "Operator", "title": "Owner"} and x["newRisksSummary"] == "none"
    assert n["impactAnalysis"] == x["record"] and x["record"].endswith("/docs/scn/SCN-TEST-001-record.md")


@pytest.mark.parametrize("field", ["short_description", "reason_for_change", "customer_impact",
                                   "plan_and_timeline", "approver_name", "approver_title",
                                   "categorization_rationale", "new_risks_summary"])
def test_a_notification_missing_required_information_fails(scn_dir, field):
    with pytest.raises(SystemExit, match=field):
        build([row(**{field: " "})], scn_dir)


@pytest.mark.parametrize("over, match", [({"scn_type": "minor"}, "unknown change type"),
                                         ({"date_initiated": "Open: soon"}, "not a date"),
                                         ({"date_finished": "12/04/2026"}, "not a date"),
                                         ({"scn_id": "SCN-TEST-009"}, "expected one record")])
def test_a_malformed_row_fails(scn_dir, over, match):
    with pytest.raises(SystemExit, match=match):
        build([row(**over)], scn_dir)


def test_a_row_shifted_by_a_stray_comma_fails():
    with pytest.raises(SystemExit, match="19 fields, header has 18"):
        scn.read_register(FIX / "stray-comma.csv")


def test_a_routine_recurring_change_gets_no_notification(scn_dir):
    """SCN-RTR-NNR."""
    doc = build([row(), row(scn_id="SCN-TEST-002", scn_type="routine-recurring")], scn_dir)
    assert [n["providerExtensions"]["scnId"] for n in doc["notifications"]] == ["SCN-TEST-001"]


def test_an_old_notification_is_kept(scn_dir):
    """SCN-CSO-HIS: nothing ages out, so more than 12 months stay available."""
    doc = build([row(date_initiated="2024-01-02", date_finished="2024-01-03"),
                 row(scn_id="SCN-TEST-002", date_initiated="2026-12-01", date_finished="2026-12-02")], scn_dir)
    assert [n["providerExtensions"]["scnId"] for n in doc["notifications"]] == ["SCN-TEST-002", "SCN-TEST-001"]


def test_every_notification_is_in_the_markdown_and_the_feed(scn_dir):
    """SCN-CSO-HRM (human-readable) and SCN-CSO-NOM (the feed)."""
    doc = build([row(), row(scn_id="SCN-TEST-002", scn_type="transformative")], scn_dir)
    md = scn.render_markdown(doc)
    assert "## SCN-TEST-001: a change" in md and "## SCN-TEST-002: a change" in md
    feed = ET.fromstring(scn.render_atom(doc))
    ns = {"a": "http://www.w3.org/2005/Atom"}
    ids = [e.find("a:id", ns).text for e in feed.findall("a:entry", ns)]
    assert sorted(i.rsplit("#", 1)[1] for i in ids) == ["SCN-TEST-001", "SCN-TEST-002"]


def test_the_package_documents_the_notification_mechanism():
    """SCN-CSO-NOM: the certification package overview lists the notifications and the feed."""
    cpo = _load("build_cpo", "package/build-cpo.py")
    listed = {f for f, _t, _d in cpo.PACKAGE}
    assert {scn.JSON_NAME, scn.FEED_NAME} <= listed
    assert scn.FEED_NAME in scn.MECHANISM


def test_the_cli_writes_all_three_views(tmp_path, scn_dir, monkeypatch):
    monkeypatch.setattr(scn, "SCN_DIR", scn_dir)
    reg = tmp_path / "reg.csv"
    with reg.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row()))
        w.writeheader()
        w.writerow(row())
    (tmp_path / "ks.json").write_text('{"signal_id": "sig-9"}')
    monkeypatch.setattr(scn, "record_file", lambda sid, d=scn_dir: f"{sid}-record.md")
    out = tmp_path / "out.json"
    assert scn.main(["--scn-register", str(reg), "--ksi-signal", str(tmp_path / "ks.json"), "--output", str(out),
                     "--md-output", str(tmp_path / "out.md"), "--atom-output", str(tmp_path / "out.atom")]) == 0
    assert json.loads(out.read_text())["signal_id"] == "sig-9"
    assert (tmp_path / "out.md").read_text().startswith("# Significant Change Notifications")
    ET.fromstring((tmp_path / "out.atom").read_text())
