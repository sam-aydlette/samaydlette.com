# =============================================================================
# False positives versus risk-accepted suppressions in the VDR.
# A check whose decision record is a false positive (the scanner's statement is
# wrong) is reported as false-positive, never as a risk-accepted suppression.
# Since 2026-12-15 every check skipped centrally in .checkov.yaml is a true
# finding declined for design or cost (risk-accepted); the false positives that
# remain are inline skips (DEC-027, DEC-051). The partition is shown against the
# real register with a .checkov.yaml that skips one of each.
# =============================================================================
import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FP_CKVS = {"CKV_AWS_86", "CKV_AWS_287", "CKV_AWS_355", "CKV_AWS_356"}
RECLASSIFIED_CKVS = {"CKV_AWS_144", "CKV_AWS_23", "CKV_AWS_174", "CKV_AWS_50", "CKV_AWS_115", "CKV_AWS_272"}


def _vdr():
    spec = importlib.util.spec_from_file_location("vdr", REPO / "scripts" / "build-vdr-report.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


vdr = _vdr()
CHECKOV = str(REPO / ".checkov.yaml")


def _mixed_checkov(tmp_path):
    p = tmp_path / ".checkov.yaml"
    p.write_text("skip-check:\n  - CKV_AWS_86\n  - CKV_AWS_68\n")
    return str(p)


def test_fp_register_loaded_from_the_decision_register():
    fp = vdr.false_positive_checks()
    assert fp == FP_CKVS, f"FP register: got {fp}"
    assert not (RECLASSIFIED_CKVS & fp)


def test_fp_checks_reported_as_false_positive_not_risk_accepted(tmp_path):
    fps = vdr.ingest_false_positives(_mixed_checkov(tmp_path))
    assert [r["tracking_id"] for r in fps] == ["CKV_AWS_86"]
    assert all(r["current_disposition"] == "false-positive" and r["decision_id"] for r in fps)


def test_fp_checks_excluded_from_risk_accepted(tmp_path):
    ra_ids = {r["tracking_id"] for r in vdr.ingest_suppressions(_mixed_checkov(tmp_path))}
    assert ra_ids == {"CKV_AWS_68"}


def test_every_central_skip_is_now_risk_accepted():
    assert vdr.ingest_false_positives(CHECKOV) == []
    assert RECLASSIFIED_CKVS <= {r["tracking_id"] for r in vdr.ingest_suppressions(CHECKOV)}


def test_no_risk_accepted_suppression_has_null_decision_id():
    # every remaining risk-accepted suppression must still map to a decision record
    supp = vdr.ingest_suppressions(CHECKOV)
    null_refs = [r["tracking_id"] for r in supp if r.get("decision_id") is None]
    assert null_refs == [], f"risk-accepted suppressions with null decision_id: {null_refs}"


def test_classify_inline_and_tfsec_findings_map_to_their_decision():
    # The audit's orphaned-open findings classify to their decision record.
    assert vdr.classify_finding("CKV2_AWS_56") == ("risk-accepted", "DEC-026")
    assert vdr.classify_finding("CKV_AWS_355") == ("false-positive", "DEC-027")
    assert vdr.classify_finding("CKV_AWS_356") == ("false-positive", "DEC-027")
    assert vdr.classify_finding("CKV2_AWS_62") == ("risk-accepted", "DEC-004")
    # tfsec AVD ids route through their Checkov equivalent.
    assert vdr.classify_finding("AVD-AWS-0089") == ("risk-accepted", "DEC-028")
    assert vdr.classify_finding("AVD-AWS-0132") == ("risk-accepted", "DEC-029")


def test_classify_unmapped_finding_is_open():
    # A genuinely-new finding has no documented suppression → stays open with no
    # decision_id, which the reconciliation gate (invariant h) fails closed on.
    assert vdr.classify_finding("CKV_AWS_9999") == (None, None)


def test_build_report_gives_every_finding_a_decision_id_or_open():
    # An inline-suppressed checkov finding and a tfsec finding must not surface
    # as orphaned-open: each carries its decision_id and a non-open disposition.
    findings = [
        {"source": "checkov", "tool_id": "CKV_AWS_356", "tracking_id": "checkov-CKV_AWS_356-r1",
         "severity": "MEDIUM", "resource": "infrastructure/bootstrap/main.tf"},
        {"source": "tfsec", "tool_id": "AVD-AWS-0132", "tracking_id": "tfsec-AVD-AWS-0132-logs",
         "severity": "LOW", "resource": "aws_s3_bucket.logs"},
    ]
    report, blocking = vdr.build_report(findings, [], set(), {})
    assert blocking == []
    by_id = {f["tracking_id"]: f for f in report["findings"]}
    assert by_id["checkov-CKV_AWS_356-r1"]["decision_id"] == "DEC-027"
    assert by_id["checkov-CKV_AWS_356-r1"]["final_disposition"] == "false-positive"
    assert by_id["tfsec-AVD-AWS-0132-logs"]["decision_id"] == "DEC-029"
    assert report["summary"]["open_findings"] == 0  # none open
    assert report["summary"]["dispositioned_findings"] == 2


def test_the_summary_names_what_each_count_counts():
    # open_findings counts open findings only; the accepted risks split into
    # findings dispositioned risk-accepted and suppressed checks, which together
    # are the one count the summary used to carry as risk_accepted.
    findings = [
        {"source": "checkov", "tool_id": "CKV_AWS_356", "tracking_id": "checkov-CKV_AWS_356-r1",
         "severity": "MEDIUM", "resource": "infrastructure/bootstrap/main.tf"},
        {"source": "checkov", "tool_id": "CKV2_AWS_56", "tracking_id": "checkov-CKV2_AWS_56-r1",
         "severity": "LOW", "resource": "aws_iam_role.x"},
        {"source": "zap", "tool_id": "10202", "tracking_id": "zap-10202-site",
         "severity": "MEDIUM", "resource": "https://example.com/"},
    ]
    sups = vdr.ingest_suppressions(REPO / ".checkov.yaml")
    report, _ = vdr.build_report(findings, sups, set(), {})
    s, f = report["summary"], report["findings"]
    assert "total_findings" not in s and "risk_accepted" not in s
    assert s["open_findings"] == sum(1 for x in f if x["final_disposition"] == "open")
    assert s["open_findings"] + s["dispositioned_findings"] == len(f)
    assert s["risk_accepted_findings"] == sum(1 for x in f if x["final_disposition"] == "risk-accepted")
    assert s["suppressed_checks"] == len(report["risk_accepted"]) == len(sups)
    assert min(s["open_findings"], s["risk_accepted_findings"], s["suppressed_checks"]) > 0  # each count exercised


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
