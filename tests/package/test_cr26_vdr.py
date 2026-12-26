"""CR26 vulnerability reports from the VDR report (scripts/package/build-cr26-vdr.py).

Pins:
- every VDR finding lands in exactly one of the VDT or the AVI, and the accepted
  ones are those FRD-ACV calls accepted (accepted / risk-accepted /
  operational-requirement decisions, and findings past VER-TFR-MAV);
- the AVI rationale is the decision record's justification; an accepted finding
  without one stops the build and writes nothing;
- every output validates against its vendored FedRAMP schema, here and under
  jsonschema;
- each record carries the joins the schemas have no field for (component, CVE,
  check, decision) under providerExtensions;
- report periods run from the previous report's end (VER-RPT-PER);
- the history keeps a finding that left the VDR, closed as Remediated, for a
  year, then drops it.
"""
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import deploy_workflows
import freshness_registers
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "package" / "fixtures" / "cr26"
SCRIPT = REPO / "scripts" / "package" / "build-cr26-vdr.py"
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import _decisions  # noqa: E402
import _fedramp_schema as fs  # noqa: E402

spec = importlib.util.spec_from_file_location("build_cr26_vdr", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

VDR = json.loads((FIX / "vdr-report.json").read_text())
REGISTER = _decisions.load(FIX / "decisions.json")
NOW = datetime(2026, 11, 5, 15, 0, tzinfo=timezone.utc)


def _build(vdr=VDR, prev_vdt=None, prev_avi=None, prev_mrh=None, now=NOW):
    return mod.build(vdr, REGISTER, prev_vdt, prev_avi, prev_mrh, now)


def _ids(records, accepted=False):
    return [(r["vulnerabilityDetail"] if accepted else r)["providerTrackingId"] for r in records]


def test_every_finding_lands_once_and_accepted_means_frd_acv():
    vdt, avi, _ = _build()
    active, accepted = _ids(vdt["vulnerabilities"]), _ids(avi["acceptedVulnerabilities"], True)
    every = [f["tracking_id"] for f in VDR["findings"]] + [r["tracking_id"] for r in VDR["risk_accepted"]]
    assert sorted(active + accepted) == sorted(every)
    assert not set(active) & set(accepted)
    assert set(accepted) == {"checkov-CKV_AWS_310-website",       # risk-accepted decision
                             "checkov-CKV_AWS_20-site",           # operational requirement
                             "dependabot-GHSA-xxxx-yyyy-zzzz",    # past VER-TFR-MAV
                             "CKV_AWS_68"}                        # suppressed check, risk-accepted


def test_the_rationale_is_the_decision_justification():
    _, avi, _ = _build()
    why = {a["vulnerabilityDetail"]["providerTrackingId"]: a["acceptanceRationale"]
           for a in avi["acceptedVulnerabilities"]}
    recs = _decisions.records(REGISTER)
    assert why["checkov-CKV_AWS_310-website"] == recs["DEC-101"]["justification"]
    assert why["checkov-CKV_AWS_20-site"] == recs["DEC-102"]["justification"]
    assert why["CKV_AWS_68"] == recs["DEC-104"]["justification"]
    assert why["dependabot-GHSA-xxxx-yyyy-zzzz"].startswith("Not remediated within 192 days")


def test_an_accepted_finding_without_a_justification_writes_nothing(tmp_path):
    vdr = json.loads(json.dumps(VDR))
    vdr["findings"][1]["decision_id"] = "DEC-999"
    (tmp_path / "vdr.json").write_text(json.dumps(vdr))
    r = subprocess.run([sys.executable, str(SCRIPT), "--vdr", str(tmp_path / "vdr.json"),
                        "--decisions", str(FIX / "decisions.json"), "--out-dir", str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "no decision justification" in r.stderr
    assert not list(tmp_path.glob("vdr-*"))


# --- VER-RPT-AVI: the information each accepted vulnerability must carry ---

def avi_gaps(record):
    """The VER-RPT-AVI items an accepted record lacks. Supplementary information is
    the provider's call, so it is not required."""
    d = record.get("vulnerabilityDetail") or {}
    det = d.get("detection") or {}
    present = {
        "tracking identifier": d.get("providerTrackingId"),
        "time of detection": det.get("detectedAt"),
        "source of detection": det.get("detectionSource") not in (None, "", "unknown"),
        "time of completed evaluation": d.get("evaluationCompletedAt"),
        "internet-reachable": isinstance(d.get("isInternetReachable"), bool),
        "likely exploitable": isinstance(d.get("isLikelyExploitable"), bool),
        "PAIN N-rating": d.get("currentRating") in range(6) and d.get("potentialAgencyImpact"),
        "explanation": (record.get("acceptanceRationale") or "").strip().lower() not in mod.PLACEHOLDERS,
    }
    return [item for item, ok in present.items() if not ok]


def test_every_accepted_record_carries_the_avi_information():
    _, avi, _ = _build()
    assert avi["acceptedVulnerabilities"]
    gaps = {a["vulnerabilityDetail"]["providerTrackingId"]: avi_gaps(a) for a in avi["acceptedVulnerabilities"]}
    assert {tid: g for tid, g in gaps.items() if g} == {}


def test_the_avi_check_catches_a_record_missing_an_item():
    _, avi, _ = _build()
    bad = json.loads(json.dumps(avi["acceptedVulnerabilities"][0]))
    del bad["vulnerabilityDetail"]["isLikelyExploitable"]
    bad["acceptanceRationale"] = "not recorded"
    assert avi_gaps(bad) == ["likely exploitable", "explanation"]


def test_a_not_recorded_explanation_stops_the_build():
    # The VDR writes "not recorded" for an acceptance whose decision has no
    # justification; that must not reach the AVI as the explanation (VER-RPT-AVI).
    vdr = json.loads(json.dumps(VDR))
    past = next(f for f in vdr["findings"] if f.get("accepted"))
    past["acceptance_explanation"] = "not recorded"
    past["decision_id"] = None
    with pytest.raises(SystemExit, match="no decision justification"):
        _build(vdr=vdr)


@pytest.mark.parametrize("key", ["internet_reachable", "likely_exploitable"])
def test_a_missing_reachability_or_exploitability_stops_the_build(key):
    # Published as "no" it would understate the risk (VER-RPT-AVI, VER-RPT-VDT).
    vdr = json.loads(json.dumps(VDR))
    vdr["risk_accepted"][0].pop(key, None)
    with pytest.raises(SystemExit, match=f"{key} is None"):
        _build(vdr=vdr)


def test_dispositions_map_to_fedramp_final_dispositions():
    vdt, _, _ = _build()
    by = {r["providerTrackingId"]: r for r in vdt["vulnerabilities"]}
    assert by["zap-10099-article"]["finalDisposition"] == "False Positive"
    assert by["grype-CVE-2099-0002-api"]["finalDisposition"] == "Fully Mitigated"
    open_ = by["grype-CVE-2099-0001-thumbnailer"]
    assert "finalDisposition" not in open_
    assert open_["projectedNextReduction"] == {"estimatedAt": "2026-11-20T00:00:00+00:00", "targetRating": 0}
    assert open_["painReductionEvents"] == [{"reducedAt": "2026-10-14T10:00:00+00:00", "rating": 3}]
    assert open_["currentRating"] == 3 and open_["isInternetReachable"] and open_["isLikelyExploitable"]
    assert open_["supplementaryRiskInformation"].startswith("File preview")


def test_records_carry_the_joins_the_schemas_lack():
    vdt, avi, _ = _build()
    rec = next(r for r in vdt["vulnerabilities"] if r["providerTrackingId"] == "grype-CVE-2099-0001-thumbnailer")
    assert rec["providerExtensions"]["componentId"] == "pkg:npm/example-thumbnailer@3.1.0"
    assert rec["providerExtensions"]["cve"] == "CVE-2099-0001"
    assert rec["providerExtensions"]["isKev"] is True
    acc = next(a["vulnerabilityDetail"] for a in avi["acceptedVulnerabilities"]
               if a["vulnerabilityDetail"]["providerTrackingId"] == "checkov-CKV_AWS_310-website")
    assert acc["providerExtensions"]["decisionId"] == "DEC-101"
    assert acc["providerExtensions"]["componentId"] == "aws::cdn_distribution::website"


def _js_valid(doc, kind):
    res = []
    for f in fs.SCHEMA_DIR.glob("fedramp-*.json"):
        res.append(("https://fedramp.gov/schemas/" + f.name, Resource.from_contents(json.loads(f.read_text()))))
    schema = json.loads((fs.SCHEMA_DIR / fs.SCHEMAS[kind]).read_text())
    v = Draft202012Validator(schema, registry=Registry().with_resources(res), format_checker=FormatChecker())
    return [e.message for e in v.iter_errors(doc)]


def test_outputs_validate_and_name_their_schema(tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPT), "--vdr", str(FIX / "vdr-report.json"),
                        "--decisions", str(FIX / "decisions.json"), "--out-dir", str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    for name, kind in ((mod.VDT_OUT, "vdt"), (mod.AVI_OUT, "avi"), (mod.MRH_OUT, "mrh")):
        doc = json.loads((tmp_path / name).read_text())
        assert doc["$schema"] == "https://fedramp.gov/schemas/" + fs.SCHEMAS[kind]
        assert doc["certificationPackageOverviewUri"] == fs.CPO_URI
        assert fs.validate(doc, kind) == []
        assert _js_valid(doc, kind) == []
    assert (tmp_path / "vdr-detail-report.md").read_text().startswith("# Vulnerability Detail Report")


def test_periods_run_from_the_previous_report():
    prev = {"reportPeriod": {"from": "2026-11-01T00:00:00+00:00", "to": "2026-11-04T15:00:00+00:00"}}
    vdt, avi, _ = _build(prev_vdt=prev, prev_avi=prev)
    assert vdt["reportPeriod"] == {"from": "2026-11-04T15:00:00+00:00", "to": NOW.isoformat()}
    assert avi["reportPeriod"]["from"] == "2026-11-04T15:00:00+00:00"
    first, _, _ = _build()
    assert first["reportPeriod"]["from"] == "2026-03-01T00:00:00+00:00"   # earliest detection


def test_a_previous_report_ending_in_the_future_stops_the_build():
    prev = {"reportPeriod": {"from": "2026-11-01T00:00:00+00:00", "to": "2027-01-01T00:00:00+00:00"}}
    with pytest.raises(SystemExit, match="starts after it ends"):
        _build(prev_vdt=prev)


def test_history_keeps_a_finding_that_left_the_vdr_then_drops_it_after_a_year():
    _, _, mrh = _build()
    vdr = json.loads(json.dumps(VDR))
    vdr["findings"] = [f for f in vdr["findings"] if f["tracking_id"] != "grype-CVE-2099-0001-thumbnailer"]
    _, _, later = _build(vdr=vdr, prev_mrh=mrh, now=NOW + timedelta(days=1))
    gone = next(r for r in later["activeVulnerabilities"]
                if r["providerTrackingId"] == "grype-CVE-2099-0001-thumbnailer")
    assert gone["finalDisposition"] == "Remediated"
    assert gone["providerExtensions"]["noLongerReportedAt"] == (NOW + timedelta(days=1)).isoformat()
    assert "projectedNextReduction" not in gone and gone["overdueStatus"] == {"isOverdue": False}
    assert fs.validate(later, "mrh") == []
    # The time it left is kept, not reset, on later runs; after a year it is dropped.
    _, _, still = _build(vdr=vdr, prev_mrh=later, now=NOW + timedelta(days=200))
    kept = next(r for r in still["activeVulnerabilities"] if r["providerTrackingId"] == gone["providerTrackingId"])
    assert kept["providerExtensions"]["noLongerReportedAt"] == gone["providerExtensions"]["noLongerReportedAt"]
    _, _, aged = _build(vdr=vdr, prev_mrh=still, now=NOW + timedelta(days=400))
    assert gone["providerTrackingId"] not in _ids(aged["activeVulnerabilities"])


def test_each_report_names_the_profile_of_the_vdr_it_came_from():
    stamp = {"profile_version": "vdr-method/2026-11-04", "conformance_sha256": "a" * 64}
    vdr = {**json.loads(json.dumps(VDR)), "methodology": {"profile": stamp}}
    for doc in _build(vdr=vdr):
        assert doc["providerExtensions"]["profile"] == stamp
        assert doc["providerExtensions"]["vdrReportId"] == "vdr-fixture"


def test_a_malformed_rating_stops_the_build():
    vdr = json.loads(json.dumps(VDR))
    vdr["findings"][0]["current_pain"] = "high"
    with pytest.raises(SystemExit, match="not N0-N5"):
        _build(vdr=vdr)


# --- wiring: both publishers build, verify what they carry forward, sign, publish ---

def _steps(by):
    if by == "deploy":
        return deploy_workflows.steps(deploy_workflows.PACKAGE)
    return deploy_workflows.refresh_steps(deploy_workflows.PACKAGE)


@pytest.mark.parametrize("wf", ["deploy", "nightly"])
def test_each_publisher_verifies_the_previous_reports_before_carrying_them_forward(wf):
    steps = _steps(wf)
    build = next(s for s in steps if "scripts/package/build-cr26-vdr.py" in s.get("run", ""))
    run = build["run"]
    assert "set -euo pipefail" in run
    # The previous copy is read only after its signature verifies, against a
    # pinned identity; an unverifiable copy stops the run.
    assert run.index("package/verify-signed.sh") < run.index('prev+=("$flag"')
    assert '"${PACKAGE_SIGNER_IDENTITY}"' in run and "refusing to carry it forward" in run and "exit 1" in run
    assert run.index("build-cr26-vdr.py") < run.index("cosign sign-blob")
    vdr = next(s for s in steps if "scripts/system/run-gates.sh vdr" in s.get("run", ""))
    assert steps.index(vdr) < steps.index(build)


def test_the_deploy_publishes_and_round_trips_the_reports():
    # The deploy uploads and round-trips what the config lists for it
    # (scripts/trust/published-set.py; tests/trust/test_published_set.py runs both steps).
    arts = {a["path"]: a for a in freshness_registers.merged()["artifacts"]}
    for name in (mod.VDT_OUT, mod.AVI_OUT, mod.MRH_OUT):
        a = arts[f".well-known/{name}"]
        assert "deploy" in a["published_by"] and a["signature"] == f".well-known/{name.removesuffix('.json')}.bundle"


def test_the_nightly_publishes_them_under_its_vdr_prefix():
    steps = deploy_workflows.refresh_steps(deploy_workflows.TRUST)
    publish = next(s for s in steps if s.get("name") == "Publish the refreshed files")["run"]
    assert "published-set.py upload --by nightly --present" in publish
    arts = {a["path"]: a for a in freshness_registers.merged()["artifacts"]}
    for name in (mod.VDT_OUT, mod.AVI_OUT, mod.MRH_OUT):
        assert "nightly" in arts[f".well-known/{name}"]["published_by"]
        assert name.startswith("vdr-"), "the nightly may write only .well-known/vdr-*"


def test_external_verification_checks_signature_and_schema():
    text = (REPO / "scripts" / "trust" / "verify-published.sh").read_text()
    assert 'published-set.py" signed' in text  # signatures: tests/trust/test_verify_published.py
    assert "for pair in vdr-detail-report:vdt vdr-accepted-vulnerabilities:avi vdr-history:mrh; do" in text
    assert "fs.validate(" in text and "providerExtensions.vdrReportId" in text


def test_an_unreadable_previous_report_stops_the_build_rather_than_dropping_history(tmp_path):
    bad = tmp_path / "prev-mrh.json"
    bad.write_text("not json")
    r = subprocess.run([sys.executable, str(SCRIPT), "--vdr", str(FIX / "vdr-report.json"),
                        "--decisions", str(FIX / "decisions.json"), "--previous-mrh", str(bad),
                        "--out-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode != 0 and "unreadable" in r.stderr
    assert not list(tmp_path.glob("vdr-*"))


# --- VER-RPT-VDT: every item on every detected, not-accepted record ---------------------------

def vdt_gaps(rec):
    """The VER-RPT-VDT items a VDT record lacks. Next reduction and final
    disposition are "if applicable": one of them, or a past reduction to N0,
    must be present; supplementary information is the provider's call."""
    ext = rec.get("providerExtensions") or {}
    over = rec.get("overdueStatus") or {}
    need = {
        "tracking id": rec.get("providerTrackingId"),
        "detection time": (rec.get("detection") or {}).get("detectedAt"),
        "detection source": (rec.get("detection") or {}).get("detectionSource"),
        "evaluation time": rec.get("evaluationCompletedAt"),
        "internet reachable": isinstance(rec.get("isInternetReachable"), bool),
        "likely exploitable": isinstance(rec.get("isLikelyExploitable"), bool),
        "current rating": isinstance(rec.get("currentRating"), int),
        "historical rating": isinstance(ext.get("historicalRating"), int),
        "overdue": isinstance(over.get("isOverdue"), bool),
        "likely overdue": isinstance(ext.get("likelyOverdue"), bool),
        "overdue explanation": over.get("explanation") or not (over.get("isOverdue") or ext.get("likelyOverdue")),
        "next reduction or disposition": rec.get("projectedNextReduction") or rec.get("finalDisposition"),
    }
    return [k for k, v in need.items() if not v]


def test_every_detected_record_carries_the_vdt_information():
    vdt, _, _ = _build()
    assert vdt["vulnerabilities"]
    assert {r["providerTrackingId"]: vdt_gaps(r) for r in vdt["vulnerabilities"]} == \
        {r["providerTrackingId"]: [] for r in vdt["vulnerabilities"]}


def test_the_vdt_check_catches_a_record_missing_an_item():
    vdt, _, _ = _build()
    rec = json.loads(json.dumps(vdt["vulnerabilities"][0]))
    del rec["providerExtensions"]["historicalRating"]
    rec["overdueStatus"] = {"isOverdue": True}
    assert vdt_gaps(rec) == ["historical rating", "overdue explanation"]


def test_the_vdt_publishes_the_historical_and_current_rating():
    vdt, _, _ = _build()
    rec = next(r for r in vdt["vulnerabilities"] if r["providerTrackingId"] == "grype-CVE-2099-0001-thumbnailer")
    assert (rec["providerExtensions"]["historicalRating"], rec["currentRating"]) == (4, 3)
    assert "Initially estimated N4" in rec["potentialAgencyImpact"]
    assert [e["rating"] for e in rec["painReductionEvents"]] == [3]


def test_a_finding_likely_to_become_overdue_says_so():
    vdt, _, _ = _build()
    rec = next(r for r in vdt["vulnerabilities"] if r["providerTrackingId"] == "grype-CVE-2099-0001-thumbnailer")
    assert rec["overdueStatus"]["isOverdue"] is False and rec["providerExtensions"]["likelyOverdue"] is True
    assert rec["overdueStatus"]["explanation"].startswith("Likely to become overdue: remediation due 2026-11-20")


@pytest.mark.parametrize("key", ["historical_pain", "will_be_overdue"])
def test_a_missing_vdt_value_stops_the_build(key):
    vdr = json.loads(json.dumps(VDR))
    vdr["findings"][0].pop(key)
    with pytest.raises(SystemExit, match="historical rating" if key == "historical_pain" else "will_be_overdue"):
        _build(vdr)


def test_the_accepted_report_and_history_say_acceptance_is_mock():
    register = _decisions.load()  # the committed register, which carries the note
    note = register["acceptance_note"]
    _, avi, mrh = mod.build(VDR, {**REGISTER, "acceptance_note": note}, None, None, None, NOW)
    assert avi["providerExtensions"]["acceptanceNote"] == mrh["providerExtensions"]["acceptanceNote"] == note
    md = mod.render_markdown("Accepted Vulnerability Info", "VER-RPT-AVI", avi["acceptedVulnerabilities"], accepted=True, note=note)
    assert note in md
    registry = fs.load_registry()
    assert not fs.validate(avi, "avi", registry) and not fs.validate(mrh, "mrh", registry)
