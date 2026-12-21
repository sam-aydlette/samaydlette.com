"""The Trust Center's system-layer inputs, as package output (scripts/package/build-trust-center-inputs.py)."""

import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("tc_inputs", REPO / "scripts" / "package" / "build-trust-center-inputs.py")
ti = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ti)


def test_checkov_skips_are_read_from_the_config(tmp_path):
    cfg = tmp_path / ".checkov.yaml"
    cfg.write_text("framework: terraform\nskip-check:\n  # DEC-003 reason\n  - CKV_AWS_144\n  - CKV2_AWS_57\nquiet: true\n")
    assert ti.read_checkov_skips(cfg) == ["CKV_AWS_144", "CKV2_AWS_57"]


def test_the_decision_log_carries_every_register_record_and_its_source():
    log, _ = ti.build()
    register = json.loads((REPO / "data" / "system" / "decisions.json").read_text())["decisions"]
    assert log["source"] == "data/system/decisions.json" and log["decisions"] == register


def test_the_inputs_carry_what_the_trust_center_shows():
    _, inp = ti.build()
    assert set(inp) == {"sources", "exceptions", "policy_config", "rules", "checkov_skips", "apps",
                        "shared_owner_role", "classification", "gate_checks"}
    assert inp["apps"] and inp["rules"] and inp["gate_checks"] == sorted(inp["gate_checks"])
    for key in ("decisions", "exceptions", "policy_config", "checkov"):
        assert (REPO / inp["sources"][key]).exists(), key


def test_it_writes_both_files(tmp_path):
    assert ti.main(["--out-dir", str(tmp_path)]) == 0
    assert json.loads((tmp_path / "decision-log.json").read_text())["decisions"]
    assert json.loads((tmp_path / "trust-center-inputs.json").read_text())["apps"]


def test_a_broken_register_stops_it(tmp_path):
    """Fail closed: a decision register that does not load is not passed on as empty."""
    import shutil
    for rel in (ti.APPS, ti.EXCEPTIONS, ti.POLICY_CONFIG, ti.CHECKOV, ti.CLASSIFICATION):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, tmp_path / rel)
    shutil.copytree(REPO / ti.POLICY_DIR, tmp_path / ti.POLICY_DIR, dirs_exist_ok=True)
    (tmp_path / ti.DECISIONS).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / ti.DECISIONS).write_text("{not json")
    try:
        ti.build(tmp_path)
    except (SystemExit, ValueError):
        return
    raise AssertionError("a broken decision register was accepted")
