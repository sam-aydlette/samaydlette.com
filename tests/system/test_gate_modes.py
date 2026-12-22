"""Gate modes are governed decision records (REQ-GAT-1, REQ-GAT-4, T53), and every
gate rejects a committed known-bad input (REQ-GAT-2).

The register (infrastructure/schemas/gate-modes.json) names the mode of every
check that implements a gate. The loader fails the build on a mode changed
without a decision record. The known-bad inputs under tests/system/fixtures/gates/ are
each rejected by the gate's own entry point, for that gate's reason.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import freshness_registers
import deploy_workflows
import pytest

REPO = Path(__file__).resolve().parents[2]
REGISTER = REPO / "infrastructure" / "schemas" / "gate-modes.json"
SCHEMA = REPO / "infrastructure" / "schemas" / "gate-modes.schema.json"
FIX = REPO / "tests" / "system" / "fixtures" / "gates"
TODAY = date(2026, 11, 4)

sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import _gates  # noqa: E402
import _reconcile as reconcile_shared  # noqa: E402


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def vdr_pipeline(work, collect, build, env):
    """run-gates.sh vdr in a fixture directory: collect the findings, then build the report from them.
    (exit code, stderr); the builder runs only when the collection succeeded, as under `set -e`."""
    c = subprocess.run([sys.executable, str(REPO / "scripts" / "system" / "collect-findings.py"), *collect,
                        "--output", "collected.json"], cwd=work, capture_output=True, text=True, env=env)
    if c.returncode != 0:
        return c.returncode, c.stderr
    b = subprocess.run([sys.executable, str(REPO / "scripts" / "package" / "build-vdr-report.py"), "--collected", "collected.json",
                        *build], cwd=work, capture_output=True, text=True, env=env)
    return b.returncode, c.stderr + b.stderr


def good():
    return json.loads(REGISTER.read_text())


def entry(cfg, check):
    return next(e for e in cfg["checks"] if e["check"] == check)


def write(tmp_path, cfg):
    p = tmp_path / "gate-modes.json"
    p.write_text(json.dumps(cfg))
    return p


# ---- the register -------------------------------------------------------------------

def test_committed_register_loads_and_matches_its_schema():
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(good(), json.loads(SCHEMA.read_text()))
    reg = _gates.load_gate_modes(REGISTER, today=TODAY)
    assert set(reg["checks"]) == set(_gates.CHECKS)
    assert len(reg["sha256"]) == 64


def test_every_gate_has_a_check():
    assert set(_gates.CHECKS.values()) == set(_gates.GATES) | {_gates.PIPELINE}


def test_a_pipeline_gate_cannot_claim_a_mode_its_script_does_not_read(tmp_path):
    cfg = good()
    entry(cfg, "frr.claims").update(mode="detect-and-recover", reason="fixture", review_by="2099-01-01")
    with pytest.raises(SystemExit, match="frr.claims: a pipeline gate does not read its mode"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


def test_pipeline_gates_are_not_published_as_method_gates():
    view = _gates.published_view(_gates.load_gate_modes(REGISTER, today=TODAY))
    assert {c["gate"] for c in view["checks"]} == set(_gates.GATES)


def test_t53_mode_changed_without_a_decision_record_fails_the_build():
    with pytest.raises(SystemExit, match="vdr.past-deadline: mode detect-and-recover differs from the method default with no reason"):
        _gates.load_gate_modes(FIX / "gate-modes-undecided.json", today=TODAY)


@pytest.mark.parametrize("field", ["decided_by", "decided_on", "review_by"])
def test_an_entry_without_its_decision_fields_fails(tmp_path, field):
    cfg = good()
    del entry(cfg, "vdr.kev")[field]
    with pytest.raises(SystemExit, match=f"missing keys \\['{field}'\\]"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


def test_a_lapsed_deviation_fails(tmp_path):
    cfg = good()
    e = entry(cfg, "runtime-divergence.observer-fault")
    assert e["mode"] == "detect-and-recover"
    e["review_by"] = "2026-11-01"
    with pytest.raises(SystemExit, match="lapsed on 2026-11-01"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


def test_a_lapsed_default_does_not_weaken_anything(tmp_path):
    cfg = good()
    entry(cfg, "vdr.kev")["review_by"] = "2026-01-01"
    assert _gates.blocks(_gates.load_gate_modes(write(tmp_path, cfg), today=TODAY), "vdr.kev")


def test_an_unrecorded_check_fails(tmp_path):
    cfg = good()
    cfg["checks"] = [e for e in cfg["checks"] if e["check"] != "reconcile.e"]
    with pytest.raises(SystemExit, match="no recorded mode: \\['reconcile.e'\\]"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


def test_an_unknown_check_or_wrong_gate_fails(tmp_path):
    cfg = good()
    cfg["checks"].append({**entry(cfg, "vdr.kev"), "check": "vdr.made-up"})
    with pytest.raises(SystemExit, match="not a check any gate implements"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)
    cfg = good()
    entry(cfg, "vdr.kev")["gate"] = "G3"
    with pytest.raises(SystemExit, match="implements G1"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


def test_missing_register_fails(tmp_path):
    with pytest.raises(SystemExit, match="not found"):
        _gates.load_gate_modes(tmp_path / "absent.json", today=TODAY)


def test_g1_records_that_it_is_stricter_than_the_method():
    e = entry(good(), "vdr.kev")
    assert e["mode"] == "block" and "Stricter than the method" in e["reason"]


def test_events_are_recorded_for_the_status_beacon(tmp_path, monkeypatch):
    reg = _gates.load_gate_modes(REGISTER, today=TODAY)
    events = tmp_path / "events.jsonl"
    monkeypatch.setenv(_gates.EVENTS_ENV, str(events))
    _gates.record_event(reg, "runtime-divergence.observer-fault", "stale", now=datetime(2026, 11, 4, tzinfo=timezone.utc))
    assert _gates.read_events(events) == [{"check": "runtime-divergence.observer-fault", "gate": "G7",
                                           "mode": "detect-and-recover", "detail": "stale",
                                           "at": "2026-11-04T00:00:00+00:00"}]


# ---- G1, G2, G3 through the VDR builder ----------------------------------------------

def _build(tmp_path, case, register=None):
    work = tmp_path / case
    shutil.copytree(FIX / case, work)
    sig = "ksi-signal.json" if (work / "ksi-signal.json").exists() else "absent.json"
    env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
    if register:
        env["GATE_MODES_FILE"] = str(register)
    rc, stderr = vdr_pipeline(work, ["--grype", "grype.json", "--opa", "absent.json"],
                              ["--kev", "kev.json", "--previous-vdr", "previous-vdr.json", "--ksi-signal", sig,
                               "--checkov-yaml", "absent.yaml", "--md-output", "", "--output", "out.json"], env)
    report = json.loads((work / "out.json").read_text())
    return subprocess.CompletedProcess([], rc, "", stderr), report


@pytest.mark.parametrize("case,reason", [
    ("g1-kev", "KEV (CISA Known Exploited Vulnerability)"),
    ("g2-top-impact", "N5+LEV+IRV"),
    ("g3-past-deadline", "past Class C SLA"),
])
def test_known_bad_input_is_rejected_for_its_gate(tmp_path, case, reason):
    r, report = _build(tmp_path, case)
    assert r.returncode == 1, r.stderr
    (f,) = report["findings"]
    assert f["is_blocking"] and f["block_reason"].startswith(reason)
    assert "VDR build-block" in r.stderr


def test_the_report_publishes_the_modes_it_ran_under(tmp_path):
    _, report = _build(tmp_path, "g1-kev")
    gates = report["methodology"]["gates"]
    assert gates["sha256"] == _gates.load_gate_modes(REGISTER)["sha256"]
    assert {c["check"]: c["mode"] for c in gates["checks"]}["vdr.kev"] == "block"


def test_a_recorded_detect_and_recover_mode_publishes_instead_of_blocking(tmp_path):
    cfg = good()
    e = entry(cfg, "vdr.past-deadline")
    e.update(mode="detect-and-recover", reason="fixture", review_by="2099-01-01")
    r, report = _build(tmp_path, "g3-past-deadline", register=write(tmp_path, cfg))
    assert r.returncode == 0, r.stderr
    assert "G3 vdr.past-deadline (detect-and-recover)" in r.stderr
    assert report["summary"]["blocking"] == 1  # still published as blocking-tier; the run continues


def test_the_builder_refuses_an_undecided_register(tmp_path):
    work = tmp_path / "w"
    shutil.copytree(FIX / "g1-kev", work)
    rc, stderr = vdr_pipeline(work, ["--grype", "grype.json", "--opa", "absent.json"],
                              ["--kev", "kev.json", "--ksi-signal", "absent.json", "--checkov-yaml", "absent.yaml",
                               "--md-output", "", "--output", "out.json"],
                              {**{k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"},
                               "GATE_MODES_FILE": str(FIX / "gate-modes-undecided.json")})
    assert rc != 0 and "differs from the method default with no reason" in stderr
    assert not (work / "out.json").exists()


# ---- the vulnerability gate (G3) ---------------------------------------------------

def test_vuln_gate_rejects_its_known_bad_input():
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "system" / "vuln-gate.py"),
                        "--vdr", str(FIX / "vuln-gate-unhandled.json")], capture_output=True, text=True)
    assert r.returncode == 1 and "CVE-2099-0004" in r.stderr


# ---- the runtime divergence gate (G4, G7) -------------------------------------------

def test_divergence_gate_rejects_its_known_bad_input():
    rd = _load("rd_gate", "system/check-runtime-divergence.py")
    signal = json.loads((FIX / "runtime-divergence-diverged.json").read_text())
    code, lines = rd.evaluate(signal, 48, now=datetime(2026, 11, 4, 12, tzinfo=timezone.utc))
    assert code == rd.BLOCK and any("KSI-FIXTURE-01" in line for line in lines)


def test_divergence_observer_fault_follows_its_recorded_mode(tmp_path, monkeypatch):
    rd = _load("rd_gate2", "system/check-runtime-divergence.py")
    signal = {"emitted_at": "2026-11-04T06:00:00+00:00", "divergence": {"status": "degraded", "unassessed": [{"ksi_id": "K"}]}}
    now = datetime(2026, 11, 4, 12, tzinfo=timezone.utc)
    assert rd.evaluate(signal, 48, now=now)[0] == rd.PASS
    cfg = good()
    entry(cfg, "runtime-divergence.observer-fault").update(mode="block")
    entry(cfg, "runtime-divergence.observer-fault").pop("reason")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("GATE_MODES_FILE", str(write(tmp_path, cfg)))
    assert rd.evaluate(signal, 48, now=now)[0] == rd.BLOCK


# ---- reconcile (G4, G5, G6) ------------------------------------------------------------

def test_reconcile_names_the_invariants_its_broken_fixture_violates(tmp_path):
    broken = REPO / "tests" / "system" / "fixtures" / "broken"
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "package" / "reconcile-package.py"), "--artifacts-dir", str(broken),
                        "--handoff", str(tmp_path / "h.json")], capture_output=True, text=True)
    assert r.returncode == 1
    failed = {line.split("(")[1][0] for line in r.stderr.splitlines() if line.strip().startswith("✗ (")}
    assert {"b", "c", "d", "e"} <= failed, r.stderr


def test_reconcile_check_names_cover_every_invariant():
    letters = set(reconcile_shared.INVARIANT_TITLES)
    assert {f"reconcile.{x}" for x in letters} <= set(_gates.CHECKS)


def test_reconcile_unreadable_tags_now_block():
    assert _gates.blocks(_gates.load_gate_modes(REGISTER, today=TODAY), "reconcile.i.unreadable")


# ---- publication: the trust center queues a detect-and-recover event ---------------

def test_trust_center_queues_each_gate_event_once_with_its_opening_time():
    tc = _load("tc_gates", "trust/build-trust-center.py")
    inp = {"vdr": {"methodology": {"gate_events": [
               {"check": "detection.zap.missing", "gate": "G7", "mode": "detect-and-recover",
                "detail": "no report", "at": "2026-11-04T08:00:00+00:00"}]}},
           "vdr_status": {"gate_events": [
               {"check": "detection.zap.missing", "gate": "G7", "mode": "detect-and-recover",
                "detail": "no report", "at": "2026-11-03T08:00:00+00:00"},
               {"check": "not-a-check", "at": "garbage"}]},
           "gate_checks": _load("tc_inputs_gates", "package/build-trust-center-inputs.py").gate_checks()}
    events = tc.gate_events(inp)
    assert list(events) == ["detection.zap.missing"]
    assert events["detection.zap.missing"]["at"] == "2026-11-03T08:00:00+00:00"
    assert tc.OPTIONS["gate_detect_recover"] and tc.WHY_YOURS["gate_detect_recover"]
    assert "gate_detect_recover" in tc.SINCE_SOURCE


def test_ci_never_honors_a_register_override(monkeypatch):
    monkeypatch.setenv("GATE_MODES_FILE", str(FIX / "gate-modes-undecided.json"))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(SystemExit, match="not honored in CI"):
        _gates.load_gate_modes(today=TODAY, default=REGISTER)


def test_event_detail_cannot_forge_a_workflow_command(tmp_path, monkeypatch, capsys):
    reg = _gates.load_gate_modes(REGISTER, today=TODAY)
    monkeypatch.setenv(_gates.EVENTS_ENV, str(tmp_path / "e.jsonl"))
    _gates.record_event(reg, "detection.zap.missing", "x\n::error::forged\r\n")
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "::error::forged" not in err
    assert "\n" not in _gates.read_events(tmp_path / "e.jsonl")[0]["detail"]


# ---- every check names its stages, owner and a known-bad input it rejects ----------

DOMAINS = REPO / "docs" / "governance" / "domains.json"
CLEAN = REPO / "tests" / "system" / "fixtures" / "clean"
WORKFLOWS = REPO / ".github" / "workflows"


def _fixture(e):
    return REPO / e["fixture"]


def _env(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_ACTIONS", "GATE_MODES_FILE", "GITHUB_SHA")}
    env[_gates.EVENTS_ENV] = str(tmp_path / "events.jsonl")
    return env


def _builder(tmp_path, e):
    """The VDR pipeline (vdr.*, detection.zap.*) on a fixture directory."""
    work = tmp_path / "w"
    shutil.copytree(_fixture(e), work)
    sig = "ksi-signal.json" if (work / "ksi-signal.json").exists() else "absent.json"
    collect = ["--grype", "grype.json", "--opa", "absent.json"]
    if e["check"].startswith("detection.zap."):
        collect += ["--zap", "zap-report.json"]
    rc, stderr = vdr_pipeline(work, collect,
                              ["--kev", "kev.json", "--previous-vdr", "previous-vdr.json", "--ksi-signal", sig,
                               "--checkov-yaml", "absent.yaml", "--md-output", "", "--output", "out.json"],
                              _env(tmp_path))
    out = (work / "out.json").read_text() if (work / "out.json").exists() else ""
    return rc != 0, stderr + out


def _detection(tmp_path, e):
    """The detection gate on its good inputs with one feed swapped for the fixture."""
    det = REPO / "tests" / "system" / "fixtures" / "detection"
    good = {"kev": "kev.json", "epss": "epss.csv", "grype": "grype.json", "dependabot": "dependabot.json",
            "previous-vdr": "previous-vdr.json", "checkov": "checkov.sarif",
            "inspector": "inspector.json", "access-analyzer": "access-analyzer.json"}
    feed = e["check"].split(".", 1)[1]
    work = tmp_path / "w"
    work.mkdir()
    for src in det.iterdir():
        shutil.copy(src, work / src.name)
    args = [sys.executable, str(REPO / "scripts" / "system" / "detection-gate.py"), "--now", "2026-11-04T12:00:00+00:00",
            "--output", "detection.json"]
    for f, name in {**good, feed: _fixture(e).name}.items():
        args += [f"--{f}", name]
    r = subprocess.run(args, cwd=work, capture_output=True, text=True, env=_env(tmp_path))
    return r.returncode != 0, r.stderr


def _vuln_gate(tmp_path, e):
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "system" / "vuln-gate.py"), "--vdr", str(_fixture(e))],
                       capture_output=True, text=True, env=_env(tmp_path))
    return r.returncode != 0, r.stderr


def _divergence(tmp_path, e, monkeypatch):
    rd = _load("rd_registry", "system/check-runtime-divergence.py")
    monkeypatch.setenv(_gates.EVENTS_ENV, str(tmp_path / "events.jsonl"))
    code, lines = rd.evaluate(json.loads(_fixture(e).read_text()), 48,
                              now=datetime(2026, 11, 4, 12, tzinfo=timezone.utc))
    return code == rd.BLOCK, "\n".join(lines)


def _reconcile(tmp_path, e, monkeypatch, capsys):
    """The three reconciliation gates, in order, on the clean set with the fixture laid over it."""
    work = tmp_path / "w"
    shutil.copytree(CLEAN, work)
    for src in _fixture(e).iterdir():
        shutil.copy(src, work / src.name)
    commit = json.loads((CLEAN / "ksi-signal.json").read_text())["provenance"]["source"]["commit"]
    collected = tmp_path / "inventory-components.json"
    collected.write_text(json.dumps({"components": json.loads((work / "ksi-signal.json").read_text())["components"]}))
    sysh, pkgh = tmp_path / "reconcile-system.json", tmp_path / "reconcile-package.json"
    system = _load("rec_registry_system", "system/reconcile-system.py")
    argv = ["--inventory", str(collected), "--handoff", str(sysh)]
    if (work / "live-tags.error").exists():
        denied = (work / "live-tags.error").read_text().strip()

        def refuse():
            raise RuntimeError(denied)
        monkeypatch.setattr(system, "enumerate_live_arns", lambda: set(json.loads((work / "live-arns.json").read_text())))
        monkeypatch.setattr(system, "enumerate_live_tags", refuse)
        argv.append("--live")
    else:
        argv += ["--live-fixture", str(work / "live-arns.json")]
        if (work / "live-tags.json").exists():
            argv += ["--live-tags-fixture", str(work / "live-tags.json")]
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GATE_MODES_FILE", raising=False)
    monkeypatch.setenv(_gates.EVENTS_ENV, str(tmp_path / "events.jsonl"))
    runs = [(system, argv),
            (_load("rec_registry_package", "package/reconcile-package.py"),
             ["--artifacts-dir", str(work), "--checkov", str(work / ".checkov.yaml"),
              "--decisions", str(work / "decisions.json"), "--system-handoff", str(sysh),
              "--collected", str(collected), "--handoff", str(pkgh)]),
            (_load("rec_registry_trust", "trust/reconcile-trust.py"),
             ["--artifacts-dir", str(work), "--dashboard", str(work / "viewer.html"), "--expect-commit", commit,
              "--package-handoff", str(pkgh)])]
    for gate, args in runs:
        if gate.main(args) != 0:
            return True, capsys.readouterr().err
    return False, capsys.readouterr().err


def _script(tmp_path, args, cwd=None):
    r = subprocess.run([sys.executable, *args], capture_output=True, text=True, cwd=cwd, env=_env(tmp_path))
    return r.returncode != 0, r.stdout + r.stderr


def _opa_plan(tmp_path, e):
    """The deploy's OPA evaluation of a Terraform plan (scripts/system/terraform-plan.sh)."""
    if not shutil.which("opa"):
        pytest.skip("opa is not on PATH")
    r = subprocess.run(["opa", "eval", "--strict-builtin-errors", "-d", str(REPO / "infrastructure" / "policy"),
                        "-i", str(_fixture(e)), "data.terraform.compliance.compliance_report"],
                       capture_output=True, text=True, check=True)
    report = json.loads(r.stdout)["result"][0]["expressions"][0]["value"]
    return report["compliant"] is False, json.dumps(report["violations"])


def _exceptions(tmp_path, e, monkeypatch, capsys):
    ex = _load("exceptions_registry", "system/check-exceptions.py")
    monkeypatch.setattr(ex, "REGISTER", _fixture(e))
    return ex.main() != 0, capsys.readouterr().err


def _sia(tmp_path, e):
    sia = _load("sia_registry", "package/sia.py")
    ev = sia.evaluate(sia.load_questions(str(REPO / "data" / "sia-questions.json")),
                      (_fixture(e) / "body.md").read_text(), sia.parse_diff((_fixture(e) / "change.diff").read_text()))
    return bool(ev["errors"]), "\n".join(ev["errors"])


def _claims(tmp_path, e):
    """The committed rule records with the fixture record in place of the one with its frr_id."""
    record = json.loads(_fixture(e).read_text())
    doc = json.loads((REPO / "data" / "frr-records.json").read_text())
    doc["records"] = [record if r["frr_id"] == record["frr_id"] else r for r in doc["records"]]
    (tmp_path / "records.json").write_text(json.dumps(doc))
    return _script(tmp_path, [str(REPO / "scripts" / "package" / "_frr.py"), "--records", str(tmp_path / "records.json"), "--claims"])


A11Y = REPO / "tools" / "a11y"


def _accessibility(tmp_path, site):
    """The rendered-page accessibility gate (scripts/system/run-gates.sh accessibility) on a site directory."""
    if not (shutil.which("node") and shutil.which("opa") and shutil.which("jq") and (A11Y / "node_modules").is_dir()):
        pytest.skip("the accessibility scanner (node, opa, jq and npm ci in tools/a11y) is not installed")
    r = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "accessibility", str(site)],
                       capture_output=True, text=True, cwd=tmp_path, env={**_env(tmp_path), "A11Y_NO_SANDBOX": "1"})
    return r.returncode != 0, r.stdout + r.stderr


def _pipeline(check, tmp_path, e, monkeypatch, capsys):
    s = REPO / "scripts"
    fx = str(_fixture(e))
    if check == "opa.plan":
        return _opa_plan(tmp_path, e)
    if check == "policy.annotations":
        if not shutil.which("opa"):
            pytest.skip("opa is not on PATH")
        return _script(tmp_path, [str(s / "package/check-policy-annotations.py"), "--policy-dir", fx])
    if check == "policy.wasm-safe":
        return _script(tmp_path, [str(s / "system/check-wasm-safe.py"), fx])
    if check == "exceptions.register":
        return _exceptions(tmp_path, e, monkeypatch, capsys)
    if check == "scn.tag":
        return _sia(tmp_path, e)
    if check == "records.agree":
        return _script(tmp_path, [str(s / "package/check-record-agreement.py"), "--root", fx])
    if check == "inventory.signal":
        return _script(tmp_path, [str(s / "package/validate-ksi-signal.py"), fx])
    if check == "frr.claims":
        return _claims(tmp_path, e)
    if check == "redaction.published":
        return _script(tmp_path, [str(s / "trust/check-published-redaction.py"), "--root", fx,
                                  "--manifest", str(freshness_registers.write_manifest(tmp_path / "windows.json"))])
    if check == "fedramp-id.published":
        return _script(tmp_path, [str(s / "package/check-fedramp-id.py"), "--root", fx])
    if check == "a11y.rendered":
        return _accessibility(tmp_path, _fixture(e))
    if check == "freshness.published":
        return _script(tmp_path, [str(s / "trust/check-evidence-freshness.py"), "--url",
                                  (_fixture(e) / "vdr-report.json").as_uri(),
                                  "--manifest", str(freshness_registers.write_manifest(tmp_path / "windows.json"))])
    if check == "pages.hash":
        return _script(tmp_path, [str(s / "system/check-page-hashes.py"), "--inventory", str(_fixture(e) / "ksi-signal.json"),
                                  "--origin", (_fixture(e) / "site").as_uri()])
    if check == "github.settings":
        return _script(tmp_path, [str(s / "system/check-manual-settings.py"), "--gate", "--github-recorded", fx])
    if check == "scg.compare":
        f = _fixture(e)
        return _script(tmp_path, [str(s / "package/compare-scg.py"), "--gate", "--guide", str(f / "secure-configuration-guide.json"),
                                  "--settings", str(f / "security-settings.json"), "--pubkey", str(f / "test-key.json"),
                                  "--github-recorded", str(f / "github"), "--now", "2026-12-14T13:00:00Z"])
    raise AssertionError(f"no runner for {check}")


# What each check's own failure says, so a fixture that fails for another reason does not count.
MARKERS = {
    "vdr.kev": "KEV (CISA Known Exploited Vulnerability)",
    "preapply.kev": "G1 preapply.kev: CVE-2099-0001",
    "vdr.top-impact-lev-irv": "N5+LEV+IRV",
    "vdr.past-deadline": "past Class C SLA",
    "vuln-gate.unhandled": "CVE-2099-0004",
    "runtime-divergence.diverged": "KSI-FIXTURE-01",
    "detection.zap.missing": "No ZAP report at zap-report.json",
    "detection.zap.stale": "ZAP report is",
    "reconcile.i.unreadable": "tag:GetResources not permitted",
    "opa.plan": "public_access_not_fully_blocked",
    "policy.annotations": "resource_types",
    "policy.wasm-safe": "format is not a string literal",
    "exceptions.register": "expired on 2026-01-01",
    "scn.tag": "`pipeline` must be answered",
    "records.agree": "POAM-001 closed 2026-06-15",
    "inventory.signal": "duplicate native_id",
    "frr.claims": "SCN-CSO-EVA",
    "redaction.published": "account ID(s)",
    "fedramp-id.published": "availability.json: fedramp_id is None",
    "freshness.published": "vdr-report.json",
    "pages.hash": "index.html: served sha256",
    "github.settings": "github.settings: attention: The prod environment has no required reviewer",
    "scg.compare": "scg.compare: drift: root-mfa",
    "a11y.rendered": "1_4_3.G18.Fail",
}


def _marker(check):
    if check in MARKERS:
        return MARKERS[check]
    if check.startswith("reconcile."):
        return f"✗ ({check.split('.')[1]})"
    return f"G7 {check}"


def _kev_preapply(tmp_path, e):
    """The pre-apply KEV gate (scripts/system/run-gates.sh kev) on the fixture's catalog and scan."""
    return _script(tmp_path, [str(REPO / "scripts" / "system" / "kev-preapply-gate.py"), "--kev", str(_fixture(e) / "kev.json"),
                              "--grype", str(_fixture(e) / "grype.json")])


def _run(check, tmp_path, monkeypatch, capsys):
    e = entry(good(), check)
    if e["gate"] == _gates.PIPELINE:
        return _pipeline(check, tmp_path, e, monkeypatch, capsys)
    if check == "preapply.kev":
        return _kev_preapply(tmp_path, e)
    if check.startswith("vdr.") or check.startswith("detection.zap."):
        return _builder(tmp_path, e)
    if check.startswith("detection."):
        return _detection(tmp_path, e)
    if check == "vuln-gate.unhandled":
        return _vuln_gate(tmp_path, e)
    if check.startswith("runtime-divergence."):
        return _divergence(tmp_path, e, monkeypatch)
    return _reconcile(tmp_path, e, monkeypatch, capsys)


@pytest.mark.parametrize("check", sorted(_gates.CHECKS))
def test_each_check_rejects_its_registered_fixture(check, tmp_path, monkeypatch, capsys):
    """Run under the committed register: a block check stops the run for its own
    reason; a detect-and-recover check records an event for itself."""
    blocked, text = _run(check, tmp_path, monkeypatch, capsys)
    if _gates.blocks(_gates.load_gate_modes(REGISTER), check):
        assert blocked and _marker(check) in text, text
    else:
        assert check in {ev["check"] for ev in _gates.read_events(tmp_path / "events.jsonl")}, text


def test_the_clean_reconcile_set_passes_so_each_overlay_fails_for_its_own_change(monkeypatch, capsys, tmp_path):
    empty = tmp_path / "empty-fixture"
    empty.mkdir()
    failed, err = _reconcile(tmp_path, {"fixture": str(empty)}, monkeypatch, capsys)
    assert not failed, err


def test_every_owner_is_a_governance_role():
    roles = {d["owner_role"] for d in json.loads(DOMAINS.read_text())["domains"]}
    assert {e["owner"] for e in good()["checks"]} <= roles


def test_every_fixture_exists():
    for e in good()["checks"]:
        p = _fixture(e)
        assert p.exists() or p.with_name(p.name + ".error").exists(), e["fixture"]


# The command each check's script runs under in the workflows. A check on the
# runner runs under `make gates STAGE=<stage>`.
RUNS = {"vdr.": "run-gates.sh vdr", "preapply.kev": "run-gates.sh kev", "detection.zap.": "run-gates.sh vdr", "detection.": "run-gates.sh detection",
        "vuln-gate.": "scripts/system/vuln-gate.py", "runtime-divergence.": "scripts/system/check-runtime-divergence.py",
        "reconcile.": "run-gates.sh reconcile", "opa.plan": "scripts/system/terraform-plan.sh",
        "policy.annotations": "make gates STAGE=pr", "policy.wasm-safe": "make gates STAGE=pr",
        "exceptions.register": "make gates STAGE=pr", "records.agree": "make gates STAGE=pr", "scn.tag": "scripts/package/sia.py",
        "inventory.signal": "scripts/package/validate-ksi-signal.py", "frr.claims": "scripts/package/_frr.py --claims",
        "redaction.published": "scripts/trust/check-published-redaction.py",
        "fedramp-id.published": "run-gates.sh fedrampid",
        "freshness.published": "scripts/trust/check-evidence-freshness.py",
        "a11y.rendered": "run-gates.sh accessibility",
        "pages.hash": "run-gates.sh pages", "github.settings": "run-gates.sh github",
        "scg.compare": "run-gates.sh scg"}


def _jobs(text):
    """{job: [lines]} for a workflow, split on its top-level job keys."""
    jobs, cur, inside = {}, None, False
    for line in text.splitlines():
        if line.startswith("jobs:"):
            inside = True
            continue
        if inside and line[:2] == "  " and line[2:3] not in (" ", "#") and line.rstrip().endswith(":"):
            cur = line.strip()[:-1]
            jobs[cur] = []
        elif cur:
            jobs[cur].append(line)
    return jobs


def _runs(cmd, line):
    """`cmd` appears in `line` as a whole command: STAGE=pr does not match STAGE=pre-apply."""
    return re.search(re.escape(cmd) + r"(?![\w-])", line) is not None


def _code(lines):
    """The lines that run, with the package half of the VDR build read as the build it completes."""
    return [ln.replace("run-gates.sh vdr-report", "run-gates.sh vdr") for ln in lines if not ln.strip().startswith("#")]


def test_each_checks_stages_match_the_workflows():
    """A step of the system deploy runs before or after `terraform apply`; the package build and the publish run after
    it. The checks workflow runs on every pull request and again before the system deploy, which waits for all of it.
    The SCN workflow runs on pull requests."""
    checks = _jobs(deploy_workflows.CHECKS.read_text())
    deploy = _code(line for wf in deploy_workflows.LAYERS for name, lines in _jobs(wf.read_text()).items() if name != "refresh"
                   for line in lines)
    nightly = "\n".join(_code(deploy_workflows.nightly_text().splitlines()))
    scn = (WORKFLOWS / "scn-tag.yml").read_text()
    apply_at = next(i for i, line in enumerate(deploy) if "terraform apply" in line and "run:" in line)
    order = deploy_workflows.jobs(deploy_workflows.DEPLOY)
    assert order["system"]["needs"] == ["checks"] and "always()" not in order["system"]["if"]
    for e in good()["checks"]:
        cmd = next(v for k, v in RUNS.items() if e["check"].startswith(k))
        found = set()
        for i, line in enumerate(deploy):
            if _runs(cmd, line) or ("run" in e and _runs(e["run"].removeprefix("scripts/"), line)):
                found.add("pre-apply" if i < apply_at else "post-apply")
            # The runner runs a check with a `run` script in the stages it lists;
            # pre-publish is the deploy's last gate, before it uploads.
            for st in e["stages"] if "run" in e else ():
                if _runs(f"make gates STAGE={st}", line) and line.strip().startswith("run:"):
                    found.add(st if st == "pre-publish" else "pre-apply" if i < apply_at else "post-apply")
        if any(_runs(cmd, line) for lines in checks.values() for line in _code(lines)):
            found |= {"pr", "pre-apply"}
        if cmd in scn:
            found.add("pr")
        # The nightly calls a check's runner command at the point it needs.
        if _runs(cmd, nightly) or ("run" in e and _runs(e["run"].removeprefix("scripts/"), nightly)):
            found.add("nightly")
        assert found == set(e["stages"]), (e["check"], found)


@pytest.mark.parametrize("field,value,msg", [
    ("stages", [], "stages must be"),
    ("stages", ["pre-apply", "pre-apply"], "stages must be"),
    ("stages", ["on-a-whim"], "stages must be"),
    ("owner", "Sam", "owner must be a governance role"),
    ("owner", "role:Risk Owner", "owner must be a governance role"),
    ("fixture", "/etc/passwd", "fixture must be a path under tests/<layer>/fixtures/"),
    ("fixture", "tests/system/fixtures/../../etc", "fixture must be a path under tests/<layer>/fixtures/"),
    ("run", "scripts/system/check-exceptions.py; rm -rf /", "run must be a script under scripts/"),
    ("run", "../check-exceptions.py", "run must be a script under scripts/"),
    ("run", "scripts/system/run-gates.sh detection extra", "run must be a script under scripts/"),
    ("run", "scripts/system/run-gates.sh $(id)", "run must be a script under scripts/"),
    ("reported_by", "scripts/system/run-gates.sh vdr; id", "reported_by must be a script under scripts/"),
    ("reported_by", "../run-gates.sh vdr", "reported_by must be a script under scripts/"),
])
def test_a_bad_stage_owner_or_fixture_fails(tmp_path, field, value, msg):
    cfg = good()
    entry(cfg, "vdr.kev")[field] = value
    with pytest.raises(SystemExit, match=msg):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)


# ---- one runner: make gates STAGE=<stage> -------------------------------------------

def test_the_pr_stage_runs_exactly_the_registered_scripts():
    runs, missing, covered = _gates.stage_runs(_gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json"), "pr")
    assert runs == ["scripts/package/check-policy-annotations.py", "scripts/system/check-wasm-safe.py",
                    "scripts/system/check-exceptions.py", "scripts/package/check-record-agreement.py"]
    assert missing == ["opa.plan", "scn.tag"]
    assert covered == []


def test_pre_apply_runs_only_what_needs_the_deploy_context():
    # A check also listed for pr ran in the jobs the deploy needs, on the same
    # commit: it is covered, not run twice.
    runs, missing, covered = _gates.stage_runs(_gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json"), "pre-apply")
    assert runs == ["scripts/system/check-runtime-divergence.py", "scripts/system/run-gates.sh detection",
                    "scripts/system/run-gates.sh kev"]
    assert missing == []
    assert covered == ["opa.plan", "policy.annotations", "policy.wasm-safe", "exceptions.register", "records.agree"]


def test_post_apply_and_pre_publish_run_the_deploys_later_gates():
    # The VDR's own checks run inside its build, not as separate scripts.
    runs, missing, covered = _gates.stage_runs(_gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json"), "post-apply")
    assert sorted(runs) == ["scripts/system/run-gates.sh claims", "scripts/system/run-gates.sh ksi",
                            "scripts/system/run-gates.sh reconcile", "scripts/system/run-gates.sh vuln"]
    assert all(m.startswith(("vdr.", "detection.zap.")) for m in missing) and covered == []
    assert _gates.stage_runs(_gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json"), "pre-publish") == (["scripts/system/run-gates.sh redaction",
                                                                                "scripts/system/run-gates.sh fedrampid",
                                                                                "scripts/system/run-gates.sh accessibility"], [], [])


def test_the_accessibility_gate_passes_a_readable_page_once_its_data_has_loaded(tmp_path):
    # The same page as the fixture with readable text, and a loading notice the
    # page hides only after its data arrives: the scan waits for it.
    site = tmp_path / "site"
    shutil.copytree(_fixture(entry(good(), "a11y.rendered")), site)
    page = site / "trust" / "index.html"
    html = page.read_text().replace("color:#9aa0a6", "color:#4b5563").replace(" hidden>", ">")
    page.write_text(html.replace("</main>", "</main><script>setTimeout(() => {"
                                 "document.querySelector('[data-tc=status]').hidden = true; }, 300);</script>"))
    blocked, text = _accessibility(tmp_path, site)
    assert not blocked, text
    assert "no gating accessibility issue" in text


def test_every_run_script_exists_and_its_check_names_its_stages():
    for e in _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")["checks"].values():
        if "run" in e:
            assert (REPO / e["run"].split()[0]).is_file(), e["run"]
            assert e["stages"], e["check"]


def test_an_unknown_stage_is_refused():
    with pytest.raises(SystemExit, match="unknown stage"):
        _gates.stage_runs(_gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json"), "whenever")


def test_the_runner_runs_every_gate_and_fails_if_any_failed(tmp_path):
    # A stand-in interpreter: the register lookup runs for real, every gate script fails.
    stub = tmp_path / "py"
    stub.write_text(f'#!/bin/sh\ncase "$1" in *_gates.py) exec {sys.executable} "$@";; esac\nexit 1\n')
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE")}
    out = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "stage", "pr"],
                         env={**env, "PYTHON": str(stub)}, capture_output=True, text=True)
    assert out.returncode == 1
    assert "4 gate(s) failed" in out.stderr


def test_the_runner_runs_a_shell_gate_with_its_subcommand(tmp_path):
    # bash runs `scripts/system/run-gates.sh detection` from infrastructure/; with no
    # detection inputs present it fails closed, which the runner reports.
    stub = tmp_path / "py"
    stub.write_text(f'#!/bin/sh\ncase "$1" in *_gates.py) exec {sys.executable} "$@";; esac\nexit 0\n')
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE", "GITHUB_ACTIONS")}
    reg = json.loads((REPO / "infrastructure" / "schemas" / "gate-modes.json").read_text())
    for c in reg["checks"]:
        if "run" in c and c["run"] != "scripts/system/run-gates.sh detection":
            del c["run"]
    path = tmp_path / "gate-modes.json"
    path.write_text(json.dumps(reg))
    # The gate writes its report in infrastructure/; leave the tree as it was.
    written = REPO / "infrastructure" / "detection.json"
    existed = written.exists()
    try:
        out = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "stage", "nightly"],
                             env={**env, "PYTHON": str(stub), "GATE_MODES_FILE": str(path)},
                             capture_output=True, text=True, cwd=tmp_path)
    finally:
        if not existed:
            written.unlink(missing_ok=True)
    assert out.returncode == 1
    assert "== scripts/system/run-gates.sh detection" in out.stdout
    assert "1 gate(s) failed: scripts/system/run-gates.sh detection" in out.stderr



# ---- one monitor: each gate run's result, per check, for the status beacon ----------

def test_the_runner_records_each_gates_result(tmp_path):
    # Every gate script fails (stub interpreter); each run is recorded as a fail.
    stub = tmp_path / "py"
    stub.write_text(f'#!/bin/sh\ncase "$1" in *_gates.py) exec {sys.executable} "$@";; esac\nexit 1\n')
    stub.chmod(0o755)
    results = tmp_path / "results.jsonl"
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE")}
    subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "stage", "pr"],
                   env={**env, "PYTHON": str(stub), "GATE_RESULTS_FILE": str(results)}, capture_output=True, text=True)
    rows = [json.loads(line) for line in results.read_text().splitlines()]
    assert [(r["run"], r["result"]) for r in rows] == [
        ("scripts/package/check-policy-annotations.py", "fail"), ("scripts/system/check-wasm-safe.py", "fail"),
        ("scripts/system/check-exceptions.py", "fail"), ("scripts/package/check-record-agreement.py", "fail")]


@pytest.mark.parametrize("files,result", [(["clean.json"], "pass"), (["leaky.json"], "fail")])
def test_a_runner_command_records_its_own_result(tmp_path, files, result):
    (tmp_path / "clean.json").write_text('{"a": 1}')
    (tmp_path / "leaky.json").write_text('{"arn": "arn:aws:iam::123456789012:role/x"}')
    results = tmp_path / "results.jsonl"
    out = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "redaction", *files], cwd=tmp_path,
                         env={**os.environ, "PYTHON": sys.executable, "GATE_RESULTS_FILE": str(results)},
                         capture_output=True, text=True)
    assert (out.returncode == 0) is (result == "pass")
    row = json.loads(results.read_text())
    assert row["run"] == "scripts/system/run-gates.sh redaction" and row["result"] == result


def test_the_beacon_reports_every_nightly_check_with_its_owner(tmp_path):
    results = tmp_path / "results.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in [
        {"run": "scripts/system/run-gates.sh vuln", "result": "fail"},
        {"run": "scripts/system/run-gates.sh vuln", "result": "pass"},       # the last result counts
        {"run": "scripts/system/run-gates.sh reconcile", "result": "fail"},
        {"run": "scripts/system/run-gates.sh detection", "result": "maybe"},  # not a result: ignored
    ]) + "\n")
    reg = _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")
    got = {r["check"]: r for r in _gates.stage_results(reg, "nightly", results)}
    assert set(got) == {n for n, e in reg["checks"].items() if "nightly" in e["stages"]}
    assert got["vuln-gate.unhandled"]["result"] == "pass"
    assert got["reconcile.a"]["result"] == "fail" and got["reconcile.a"]["owner"] == reg["checks"]["reconcile.a"]["owner"]
    assert got["detection.kev"]["result"] == "not run"
    assert got["vdr.kev"]["result"] == "not run"        # reported_by the VDR build, which reported nothing here
    assert got["detection.zap.stale"]["result"] == "not on the runner"
    assert all(r["result"] == "not run" or r["result"] == "not on the runner"
               for r in _gates.stage_results(reg, "nightly", tmp_path / "absent.jsonl"))


VDR_CHECKS = ("vdr.kev", "vdr.top-impact-lev-irv", "vdr.past-deadline")


@pytest.mark.parametrize("result", ["pass", "fail"])
def test_the_vdr_checks_report_the_vdr_builds_result(tmp_path, result):
    # The three checks run inside one VDR build, which records one result.
    results = tmp_path / "results.jsonl"
    results.write_text(json.dumps({"run": "scripts/system/run-gates.sh vdr", "result": result}) + "\n")
    reg = _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")
    for stage in ("post-apply", "nightly"):
        got = {r["check"]: r["result"] for r in _gates.stage_results(reg, stage, results)}
        assert all(got[c] == result for c in VDR_CHECKS), (stage, got)


def test_the_runner_does_not_run_a_check_another_step_reports():
    reg = _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")
    for stage in ("post-apply", "nightly"):
        runs, missing, covered = _gates.stage_runs(reg, stage)
        assert "scripts/system/run-gates.sh vdr" not in runs
        assert not set(VDR_CHECKS) & set(missing) and not set(VDR_CHECKS) & set(covered)


def test_a_check_with_both_a_run_script_and_a_reporter_fails(tmp_path):
    cfg = good()
    entry(cfg, "vdr.kev")["run"] = "scripts/system/run-gates.sh vuln"
    with pytest.raises(SystemExit, match="not both"):
        _gates.load_gate_modes(write(tmp_path, cfg), today=TODAY)
    jsonschema = pytest.importorskip("jsonschema")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(cfg, json.loads(SCHEMA.read_text()))


def test_every_nightly_gate_run_through_run_gates_records_its_result():
    """The status beacon reports a nightly check as "not run" unless its runner
    records a result, and the watchdog counts that as a failing gate. Every
    `scripts/system/run-gates.sh <cmd>` a nightly-stage check names must be on the
    runner's record list."""
    src = (REPO / "scripts" / "system" / "run-gates.sh").read_text()
    recorded = set(re.search(r"^  ([a-z|]+)\)\n    trap 'record ", src, re.M).group(1).split("|"))
    reg = json.loads(REGISTER.read_text())
    nightly = {(c.get("run") or c["reported_by"]).split()[1] for c in reg["checks"]
               if "nightly" in c["stages"]
               and (c.get("run") or c.get("reported_by") or "").startswith("scripts/system/run-gates.sh ")}
    assert "vdr" in nightly
    assert nightly and nightly <= recorded, nightly - recorded


# ---- reconciliation, one layer at a time --------------------------------------------

@pytest.mark.parametrize("args,layers", [((), ["system", "package", "trust"]), (("system",), ["system"]),
                                         (("package",), ["package"]), (("trust",), ["trust"])])
def test_reconcile_runs_every_layer_in_order_or_the_one_named(tmp_path, args, layers):
    stub, log, results = tmp_path / "py", tmp_path / "log", tmp_path / "results.jsonl"
    stub.write_text(f'#!/bin/sh\nbasename "$1" >> {log}\n')
    stub.chmod(0o755)
    env = {**os.environ, "PYTHON": str(stub), "EXPECT_COMMIT": "c", "GATE_RESULTS_FILE": str(results)}
    r = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "reconcile", *args], env=env,
                       cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert log.read_text().split() == [f"reconcile-{layer}.py" for layer in layers]
    # Whichever layer runs, it reports the one gate the register names; a failing layer stops the ones after it.
    assert json.loads(results.read_text())["run"] == "scripts/system/run-gates.sh reconcile"


@pytest.mark.parametrize("args", [("nowhere",), ("system", "trust")])
def test_reconcile_refuses_an_unknown_layer(tmp_path, args):
    r = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "reconcile", *args],
                       env={**os.environ, "PYTHON": "/bin/true", "EXPECT_COMMIT": "c"}, capture_output=True, text=True)
    assert r.returncode == 2


def test_a_failing_layer_stops_the_layers_after_it(tmp_path):
    stub, log = tmp_path / "py", tmp_path / "log"
    stub.write_text(f'#!/bin/sh\nbasename "$1" >> {log}\ncase "$1" in *reconcile-package.py) exit 1;; esac\n')
    stub.chmod(0o755)
    r = subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "reconcile"],
                       env={**os.environ, "PYTHON": str(stub), "EXPECT_COMMIT": "c"}, capture_output=True, text=True)
    assert r.returncode != 0
    assert log.read_text().split() == ["reconcile-system.py", "reconcile-package.py"]
