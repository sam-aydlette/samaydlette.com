"""Amazon Inspector and IAM Access Analyzer findings as VDR evidence.

The AWS adapter (scripts/system/aws-findings-adapter.py) turns each into a normalized
finding, which the VDR build reads like any other platform's and the
vulnerability gate governs: without a decision record naming it, the gate fails.
The published fields carry no account ID, and the resource resolves to the
inventoried component it names.
"""
import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "system" / "fixtures" / "detection"


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


vdr = _load("vdr_aws", "package/build-vdr-report.py")
collector = _load("collector_aws", "system/collect-findings.py")
aws = _load("aws_adapter", "system/aws-findings-adapter.py")
gate = _load("vuln_gate_aws", "system/vuln-gate.py")


def test_an_inspector_finding_is_one_cve_in_one_package_of_one_function():
    (f,) = aws.ingest_inspector(FIX / "inspector.json")
    assert f["source"] == "inspector" and f["cve"] == "CVE-2026-0001"
    assert f["tracking_id"] == "inspector-CVE-2026-0001-samaydlette-com-silk-reeling-examplepkg"
    assert f["resource"] == "arn:aws:lambda:us-east-2:ACCOUNT:function:samaydlette-com-silk-reeling"
    assert f["cvss_vector"].startswith("CVSS:3.1/") and f["fix_state"] == "fixed" and f["fix_versions"] == ["1.0.1"]


def test_an_access_analyzer_finding_names_the_principal_and_access_without_the_account():
    (f,) = aws.ingest_access_analyzer(FIX / "access-analyzer.json")
    assert f["source"] == "access-analyzer" and f["severity"] == "MEDIUM"
    assert f["tracking_id"] == "access-analyzer-11111111-2222-3333-4444-555555555555"
    assert "token.actions.githubusercontent.com" in f["description"] and "sts:AssumeRoleWithWebIdentity" in f["description"]
    assert "000000000000" not in json.dumps(f)


def test_public_access_is_high_and_resolved_findings_are_not_carried(tmp_path):
    doc = json.loads((FIX / "access-analyzer.json").read_text())
    resolved = dict(doc["findings"][0], id="resolved", status="RESOLVED")
    doc["findings"] = [dict(doc["findings"][0], isPublic=True), resolved]
    p = tmp_path / "a.json"
    p.write_text(json.dumps(doc))
    assert [(f["severity"], f["title"].split()[0]) for f in aws.ingest_access_analyzer(p)] == [("HIGH", "Public")]


def test_suppressed_and_archived_findings_are_still_carried(tmp_path):
    for name, ingest, status in (("inspector.json", aws.ingest_inspector, "SUPPRESSED"),
                                 ("access-analyzer.json", aws.ingest_access_analyzer, "ARCHIVED")):
        doc = json.loads((FIX / name).read_text())
        doc["findings"][0]["status"] = status
        p = tmp_path / name
        p.write_text(json.dumps(doc))
        assert len(ingest(p)) == 1


def test_the_findings_resolve_to_their_inventoried_components():
    index = {"arn:aws:lambda:us-east-2:ACCOUNT:function:samaydlette-com-silk-reeling": "aws::function::silk_reeling",
             "arn:aws:iam::ACCOUNT:role/github-actions-deploy-oidc": "aws::iam_role::deploy"}
    found = aws.ingest_inspector(FIX / "inspector.json") + aws.ingest_access_analyzer(FIX / "access-analyzer.json")
    assert [vdr.resolve_component(f, index) for f in found] == ["aws::function::silk_reeling", "aws::iam_role::deploy"]


def test_an_undecided_finding_from_either_feed_fails_the_vulnerability_gate():
    found = aws.ingest_inspector(FIX / "inspector.json") + aws.ingest_access_analyzer(FIX / "access-analyzer.json")
    vulns = gate.vulns_from_vdr({"findings": found})
    ids = {v["id"] for v in vulns}
    assert ids == {"CVE-2026-0001", "access-analyzer-11111111-2222-3333-4444-555555555555"}
    assert {v["id"] for v in gate.find_unhandled(vulns, {})} == ids


def test_the_two_source_lists_agree():
    assert vdr.VULN_SOURCES == gate.VULN_SOURCES


def test_the_adapters_document_is_what_the_build_reads(tmp_path):
    out = tmp_path / "aws-findings.json"
    assert aws.main(["--inspector", str(FIX / "inspector.json"), "--access-analyzer", str(FIX / "access-analyzer.json"),
                     "--output", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["platform"] == "aws" and doc["schema_version"] == "findings/v1"
    assert collector.ingest_findings(out) == aws.ingest_inspector(FIX / "inspector.json") + aws.ingest_access_analyzer(FIX / "access-analyzer.json")


def test_absent_aws_feeds_give_an_empty_document_not_a_failure(tmp_path):
    # Whether a feed was fetched is the detection gate's job (G7), which runs first.
    out = tmp_path / "aws-findings.json"
    aws.main(["--inspector", str(tmp_path / "none.json"), "--output", str(out)])
    assert collector.ingest_findings(out) == []


def test_a_security_hub_finding_is_one_failed_control_on_one_resource_without_the_account():
    f, g = aws.ingest_security_hub(FIX / "security-hub.json")
    assert f["source"] == "security-hub" and f["tool_id"] == "Lambda.3" and f["severity"] == "LOW"
    assert f["tracking_id"] == "security-hub-Lambda.3-samaydlette-com-silk-reeling"
    assert f["resource"] == "arn:aws:lambda:us-east-2:ACCOUNT:function:samaydlette-com-silk-reeling"
    assert g["tool_id"] == "IAM.19" and g["tracking_id"] == "security-hub-IAM.19-read_only"
    assert "000000000000" not in json.dumps([f, g])


def test_only_failed_active_security_hub_findings_are_carried_and_suppressed_ones_are_kept(tmp_path):
    doc = json.loads((FIX / "security-hub.json").read_text())
    base = doc["findings"][0]
    doc["findings"] = [dict(base, Compliance={"Status": "PASSED", "SecurityControlId": "Lambda.3"}),
                       dict(base, RecordState="ARCHIVED"),
                       dict(base, Workflow={"Status": "SUPPRESSED"}),
                       dict(base, Severity={"Label": "SURPRISING"})]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(doc))
    assert [f["severity"] for f in aws.ingest_security_hub(p)] == ["LOW", "MEDIUM"]


def test_a_security_hub_finding_is_decided_by_the_record_naming_its_control():
    # A configuration finding: decided through applies_to.check_ids, as Checkov's are.
    f, g = aws.ingest_security_hub(FIX / "security-hub.json")
    assert f["source"] not in vdr.VULN_SOURCES
    assert vdr.classify_finding(f["tool_id"]) == ("risk-accepted", "DEC-010")
    assert vdr.classify_finding(g["tool_id"]) == ("risk-accepted", "DEC-044")
    assert vdr.classify_finding("NotAControl.1") == (None, None)


def test_one_days_guardduty_findings_of_one_type_are_one_finding_without_the_account_or_ip():
    (f,) = aws.ingest_guardduty(FIX / "guardduty.json")
    assert f["source"] == "guardduty" and f["tool_id"] == "Policy:IAMUser/RootCredentialUsage"
    assert f["tracking_id"] == "guardduty-Policy-IAMUser-RootCredentialUsage-2026-11-03"
    assert f["severity"] == "LOW" and f["detected_at"] == "2026-11-03T14:31:18.000Z"
    assert f["resource"] == "arn:aws:iam::ACCOUNT:root"
    assert "96 event(s) in 2 GuardDuty finding(s)" in f["description"]
    assert "DescribeRegions" in f["description"] and "GetMFADevice" in f["description"]
    text = json.dumps(f)
    assert "000000000000" not in text and "192.0.2.10" not in text


def test_another_day_or_type_is_a_new_guardduty_finding_and_the_highest_severity_wins(tmp_path):
    doc = json.loads((FIX / "guardduty.json").read_text())
    a, b = doc["findings"]
    later = dict(a, Service=dict(a["Service"], EventLastSeen="2026-11-04T09:00:00.000Z"))
    other = dict(a, Type="Recon:IAMUser/MaliciousIPCaller")
    doc["findings"] = [a, dict(b, Severity=7.5, Service=dict(b["Service"], Archived=True)), later, other]
    p = tmp_path / "g.json"
    p.write_text(json.dumps(doc))
    found = {f["tracking_id"]: f["severity"] for f in aws.ingest_guardduty(p)}
    assert found == {"guardduty-Policy-IAMUser-RootCredentialUsage-2026-11-03": "HIGH",
                     "guardduty-Policy-IAMUser-RootCredentialUsage-2026-11-04": "LOW",
                     "guardduty-Recon-IAMUser-MaliciousIPCaller-2026-11-03": "LOW"}


def test_an_undecided_guardduty_finding_fails_the_vulnerability_gate_and_a_record_naming_it_passes():
    (f,) = aws.ingest_guardduty(FIX / "guardduty.json")
    assert f["source"] in vdr.VULN_SOURCES
    vulns = gate.vulns_from_vdr({"findings": [f]})
    assert [v["id"] for v in gate.find_unhandled(vulns, {})] == [f["tracking_id"]]
    register = {f["tracking_id"]: {"disposition": "accepted", "review_by": "2099-01-01"}}
    assert gate.find_unhandled(vulns, register) == []
