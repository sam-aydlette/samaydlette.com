"""G7 Detection (T52, VDR-CSO-FAV): the run fails when detection itself failed.

Each known-bad input under tests/system/fixtures/detection/ fails the gate for its own
reason; the all-good set passes. The workflows no longer substitute empty
documents, so these are the inputs a failed scanner or feed now produces.
"""
import importlib.util
import json
import re
import os
import shutil
import subprocess
import sys
from pathlib import Path

import deploy_workflows
import pytest

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "system" / "fixtures" / "detection"
CONFIG = REPO / "infrastructure" / "schemas" / "detection-feeds.json"
SCHEMA = REPO / "infrastructure" / "schemas" / "detection-feeds.schema.json"
NOW = "2026-11-04T12:00:00+00:00"

GOOD = {"kev": "kev.json", "epss": "epss.csv", "grype": "grype.json", "dependabot": "dependabot.json",
        "previous-vdr": "previous-vdr.json", "checkov": "checkov.sarif",
        "inspector": "inspector.json", "access-analyzer": "access-analyzer.json",
        "security-hub": "security-hub.json", "guardduty": "guardduty.json"}


def _load():
    spec = importlib.util.spec_from_file_location("detection_gate", REPO / "scripts" / "system" / "detection-gate.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(tmp_path, **swap):
    """Run the gate on the good set with some inputs swapped; returns (rc, summary, stderr)."""
    files = {**GOOD, **swap}
    work = tmp_path / "w"
    work.mkdir()
    for name in set(files.values()):
        for src in FIX.glob(name + "*"):
            shutil.copy(src, work / src.name)
    args = [sys.executable, str(REPO / "scripts" / "system" / "detection-gate.py"), "--now", NOW, "--output", "detection.json"]
    for feed, name in files.items():
        args += [f"--{feed}", name]
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE")}
    r = subprocess.run(args, cwd=work, capture_output=True, text=True, env=env)
    summary = json.loads((work / "detection.json").read_text()) if (work / "detection.json").exists() else None
    return r.returncode, summary, r.stderr


def test_committed_config_matches_its_schema():
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(json.loads(CONFIG.read_text()), json.loads(SCHEMA.read_text()))
    assert _load().load_config()["feeds"]["grype"]["max_age_hours"] == 120


def test_all_good_inputs_pass(tmp_path):
    rc, summary, err = run(tmp_path)
    assert rc == 0, err
    assert summary["result"] == "ok" and {f["feed"] for f in summary["feeds"]} == set(GOOD)
    assert all(f["status"] == "ok" and f["mode"] == "block" for f in summary["feeds"])
    assert {f["feed"]: f["age_hours"] for f in summary["feeds"] if f["age_hours"] is not None} == \
        {"kev": 19.0, "epss": 12.0, "grype": 5.7}


@pytest.mark.parametrize("feed,bad,reason", [
    ("kev", "kev-stale.json", "dateReleased is 811.0h old (max 336h)"),
    ("kev", "kev-empty.json", "no vulnerabilities[]"),
    ("kev", "absent.json", "missing (no file produced)"),
    ("epss", "epss-stale.csv", "score_date is 180.0h old (max 72h)"),
    ("epss", "epss-empty.csv", "no scores"),
    ("grype", "grype-old-db.json", "vulnerability database is 365.7h old (max 120h)"),
    ("grype", "grype-invalid-db.json", "not reported valid"),
    ("grype", "grype-incomplete.json", "no matches[]"),
    ("dependabot", "dependabot-missing.json", "HTTP 403: Resource not accessible by integration"),
    ("dependabot", "dependabot-object.json", "not a JSON array"),
    ("previous-vdr", "previous-vdr-bad.json", "no findings[]"),
    ("checkov", "checkov-fallback.sarif", "the empty fallback document"),
    ("inspector", "inspector-lambda-off.json", "Lambda scanning is not ENABLED"),
    ("inspector", "absent.json", "missing"),
    ("access-analyzer", "access-analyzer-inactive.json", "the analyzer is DISABLED, not ACTIVE"),
    ("access-analyzer", "absent.json", "missing"),
    ("security-hub", "security-hub-no-nist.json", "the NIST SP 800-53 r5 standard is not enabled"),
    ("security-hub", "absent.json", "missing"),
    ("guardduty", "guardduty-disabled.json", "the detector is DISABLED, not ENABLED"),
    ("guardduty", "absent.json", "missing"),
])
def test_t52_each_failed_input_fails_the_gate_for_its_reason(tmp_path, feed, bad, reason):
    rc, summary, err = run(tmp_path, **{feed: bad})
    assert rc == 1
    failed = [f for f in summary["feeds"] if f["status"] == "failed"]
    assert [f["feed"] for f in failed] == [feed]
    assert reason in failed[0]["problem"]
    assert f"G7 detection.{feed}" in err


def test_every_failure_is_reported_not_only_the_first(tmp_path):
    rc, summary, _ = run(tmp_path, kev="kev-stale.json", dependabot="dependabot-missing.json",
                         checkov="checkov-fallback.sarif")
    assert rc == 1
    assert sorted(f["feed"] for f in summary["feeds"] if f["status"] == "failed") == ["checkov", "dependabot", "kev"]


def test_each_grype_scan_is_checked_separately(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    for n in ("grype.json", "grype-old-db.json"):
        shutil.copy(FIX / n, work / n)
    gate = _load()
    cfg = gate.load_config()
    from datetime import datetime
    res = gate.check_grype([work / "grype.json", work / "grype-old-db.json", work / "absent.json"], cfg,
                           datetime.fromisoformat(NOW))
    assert [bool(r.get("problem")) for r in res] == [False, True, True]


def test_every_detection_feed_has_a_governed_mode():
    sys.path.insert(0, str(REPO / "scripts" / "system"))
    sys.path.insert(0, str(REPO / "scripts" / "package"))
    sys.path.insert(0, str(REPO / "scripts" / "trust"))
    sys.path.insert(0, str(REPO / "scripts" / "lib"))
    import _gates
    reg = _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")
    for feed in _load().FEEDS:
        assert _gates.blocks(reg, f"detection.{feed}")
    assert _gates.blocks(reg, "detection.zap.missing") and _gates.blocks(reg, "detection.zap.stale")


def test_a_missing_or_invalid_config_fails_closed(tmp_path):
    gate = _load()
    with pytest.raises(SystemExit, match="not found"):
        gate.load_config(tmp_path / "absent.json")
    cfg = json.loads(CONFIG.read_text())
    del cfg["feeds"]["epss"]
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit, match="feeds must list exactly"):
        gate.load_config(p)


def test_the_workflows_no_longer_substitute_empty_documents():
    for wf, text in (("the deploy", deploy_workflows.text()),
                     ("the nightly", (REPO / ".github" / "workflows" / "evidence-nightly.yml").read_text())):
        for stand_in in ("echo '{\"matches\":[]}'", "echo '[]' > dependabot-alerts.json",
                         "echo '{\"vulnerabilities\":[]}'", "printf 'cve,epss,percentile\\n'",
                         "echo '{\"findings\":[]}'", "\"version\": \"fallback\"", "\"version\":\"fallback\"",
                         "echo '{\"results\": []}'", "> grype-python.json || true"):
            assert stand_in not in text, f"{wf} still writes {stand_in}"
        # The deploy runs detection through the gate runner, which runs the
        # register's `run` for it: scripts/system/run-gates.sh detection.
        runs_detection = "scripts/system/run-gates.sh detection" in text or "run: make gates STAGE=pre-apply" in text
        assert runs_detection and "system/fetch-detection-feeds.sh" in text and "system/fetch-aws-feeds.sh" in text
    reg = json.loads((REPO / "infrastructure" / "schemas" / "gate-modes.json").read_text())
    assert {c.get("run") for c in reg["checks"] if c["check"] == "detection.kev"} == {"scripts/system/run-gates.sh detection"}


def test_the_deploy_checks_detection_before_it_applies():
    text = deploy_workflows.SYSTEM.read_text()
    assert text.index("name: Fetch detection feeds") < text.index("name: Gates for the pre-apply stage")
    assert text.index("name: Gates for the pre-apply stage") < text.index("name: Terraform Apply")


def test_the_fetch_scripts_never_write_a_stand_in():
    assert "fail()" in (REPO / "scripts" / "system" / "_fetch-common.sh").read_text()
    for script in ("system/fetch-detection-feeds.sh", "system/fetch-aws-feeds.sh"):
        text = (REPO / "scripts" / script).read_text()
        assert "source \"$here/_fetch-common.sh\"" in text and "fail " in text
        for stand_in in ("echo '[]'", "{\"vulnerabilities\":[]}", "{\"findings\":[]}"):
            assert stand_in not in text


def test_only_the_aws_fetch_script_calls_aws_and_it_fetches_exactly_the_aws_feeds():
    cfg = json.loads(CONFIG.read_text())["feeds"]
    aws_feeds = {name for name, f in cfg.items() if f["platform"] == "aws"}
    assert aws_feeds == {"inspector", "access-analyzer", "security-hub", "guardduty"}
    assert "aws " not in (REPO / "scripts" / "system" / "fetch-detection-feeds.sh").read_text()
    fetched = set(re.findall(r"^rm -f (.*)$", (REPO / "scripts" / "system" / "fetch-aws-feeds.sh").read_text(), re.M)[0].split())
    assert fetched == {f"{name}-findings.json*" for name in aws_feeds}


def test_a_feed_without_a_known_platform_fails_closed(tmp_path):
    gate = _load()
    cfg = json.loads(CONFIG.read_text())
    cfg["feeds"]["kev"]["platform"] = "gcp"
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit, match="kev.platform"):
        gate.load_config(p)


def test_the_fetch_script_keeps_error_text_on_one_line(tmp_path):
    r = subprocess.run(["bash", "-c", f"source {REPO / 'scripts' / 'system' / '_fetch-common.sh'}; "
                        "cd " + str(tmp_path) + " && fail x.json $'bad\\n::error::forged'"],
                       capture_output=True, text=True)
    assert r.stdout.count("\n") == 1 and "::error::" not in r.stdout
    assert "\n" not in (tmp_path / "x.json.error").read_text()


def test_a_missing_dast_report_now_blocks_the_build(tmp_path):
    work = tmp_path / "w"
    shutil.copytree(REPO / "tests" / "system" / "fixtures" / "gates" / "g1-kev", work)
    (work / "kev.json").write_text('{"vulnerabilities": []}')
    (work / "zap-report.json.error").write_text("no zap-dast-report artifact")
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE")}
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "system" / "collect-findings.py"), "--grype", "grype.json",
                        "--zap", "zap-report.json", "--opa", "absent.json", "--output", "collected.json"],
                       cwd=work, capture_output=True, text=True, env=env)
    assert r.returncode == 1 and "No ZAP report at zap-report.json (no zap-dast-report artifact)" in r.stderr
    assert not (work / "collected.json").exists()


def _aws_doc(tmp_path, name, base, **change):
    doc = json.loads((FIX / base).read_text())
    for path, value in change.items():
        node = doc
        keys = path.split("__")
        for k in keys[:-1]:
            node = node[k]
        node[keys[-1]] = value
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


@pytest.mark.parametrize("change,reason", [
    ({"account__state__status": "DISABLED"}, "not ENABLED for the account"),
    ({"coverage": []}, "no Lambda function is covered"),
    ({"coverage": [{"resourceType": "AWS_LAMBDA_FUNCTION",
                    "scanStatus": {"statusCode": "INACTIVE", "reason": "UNSUPPORTED_RUNTIME"}}]},
     "1 covered Lambda function(s) not being scanned (UNSUPPORTED_RUNTIME)"),
    ({"findings": None}, "no findings[]"),
])
def test_an_empty_inspector_result_counts_only_while_it_is_on_and_scanning(tmp_path, change, reason):
    r = _load().check_inspector(_aws_doc(tmp_path, "i.json", "inspector.json", **change))
    assert reason in r["problem"]


@pytest.mark.parametrize("change,reason", [
    ({"analyzer__type": "ORGANIZATION"}, "not the account-level external-access analyzer"),
    ({"findings": None}, "no findings[]"),
])
def test_an_empty_access_analyzer_result_counts_only_from_the_active_account_analyzer(tmp_path, change, reason):
    r = _load().check_access_analyzer(_aws_doc(tmp_path, "a.json", "access-analyzer.json", **change))
    assert reason in r["problem"]


def test_a_good_inspector_and_analyzer_feed_count_their_findings():
    gate = _load()
    assert gate.check_inspector(FIX / "inspector.json")["count"] == 1
    assert gate.check_access_analyzer(FIX / "access-analyzer.json")["count"] == 1
    assert gate.check_security_hub(FIX / "security-hub.json")["count"] == 2


@pytest.mark.parametrize("change,reason", [
    ({"hub": None}, "Security Hub is not enabled for the account"),
    ({"standards": [{"StandardsArn": "arn:aws:securityhub:us-east-2::standards/nist-800-53/v/5.0.0",
                     "StandardsStatus": "INCOMPLETE"}]}, "is INCOMPLETE, not READY"),
    ({"standards": None}, "no standards[]"),
    ({"findings": None}, "no findings[]"),
])
def test_an_empty_security_hub_result_counts_only_while_the_nist_standard_runs(tmp_path, change, reason):
    r = _load().check_security_hub(_aws_doc(tmp_path, "s.json", "security-hub.json", **change))
    assert reason in r["problem"]


def test_a_good_guardduty_feed_counts_its_findings():
    assert _load().check_guardduty(FIX / "guardduty.json")["count"] == 2


@pytest.mark.parametrize("change,reason", [
    ({"detector": None}, "the detector is absent, not ENABLED"),
    ({"detector__Features": [{"Name": "CLOUD_TRAIL", "Status": "DISABLED"}]}, "not reading CloudTrail"),
    ({"detector__Features": []}, "not reading CloudTrail"),
    ({"findings": None}, "no findings[]"),
])
def test_an_empty_guardduty_result_counts_only_while_the_detector_reads_cloudtrail(tmp_path, change, reason):
    r = _load().check_guardduty(_aws_doc(tmp_path, "g.json", "guardduty.json", **change))
    assert reason in r["problem"]
