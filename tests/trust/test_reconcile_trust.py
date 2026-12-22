# =============================================================================
# Reconciliation, trust layer (scripts/trust/reconcile-trust.py): (d) for the Trust
# Center page, (f), and the published report. (l) is in
# test_reconcile_boundary_map.py.
# =============================================================================
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CLEAN = REPO / "tests" / "system" / "fixtures" / "clean"


def _load():
    spec = importlib.util.spec_from_file_location("reconcile_trust", REPO / "scripts" / "trust" / "reconcile-trust.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


rc = _load()

SIGNAL = {"signal_id": "s-1", "emitted_at": "2026-06-13T15:00:00Z", "provenance": {"source": {"commit": "abc123"}},
          "components": []}


MODES = {"reconcile.d": {"gate": "G5", "mode": "block"}, "reconcile.f": {"gate": "G6", "mode": "block"},
         "reconcile.l": {"gate": "G6", "mode": "block"}}


def handoff(tmp_path, held, deferred, modes=MODES):
    p = tmp_path / "package.json"
    p.write_text(json.dumps({"schema": "reconcile-handoff/1", "layer": "package", "held": held, "deferred": deferred,
                             "modes": modes}))
    return p


def test_d_impact_reads_the_trust_center_page():
    assert rc.check_d_page((REPO / "website" / "trust" / "index.html").read_text()) == []


def test_d_impact_catches_low_dashboard():
    assert rc.check_d_page("<h3>FIPS-199 Low</h3>") == ["(d) dashboard impact level is 'low', expected 'moderate'"]


def test_f_freshness_catches_stale_commit():
    v = rc.check_f_freshness(SIGNAL, expected_commit="different")
    assert any("commit" in x for x in v)


def test_the_report_lists_every_invariant_with_what_the_earlier_gates_deferred(tmp_path):
    report = tmp_path / "r.json"
    commit = json.loads((CLEAN / "ksi-signal.json").read_text())["provenance"]["source"]["commit"]
    assert rc.main(["--artifacts-dir", str(CLEAN), "--dashboard", str(CLEAN / "viewer.html"), "--expect-commit",
                    commit, "--package-handoff", str(handoff(tmp_path, list("abcdehj"), ["i"])),
                    "--report", str(report)]) == 0
    status = {i["id"]: i["status"] for i in json.loads(report.read_text())["invariants"]}
    assert status == {"a": "held", "b": "held", "c": "held", "d": "held", "e": "held", "f": "held",
                      "h": "held", "i": "deferred", "j": "held", "l": "deferred"}


def test_no_report_without_the_package_gate(tmp_path):
    with pytest.raises(SystemExit, match="fail-closed"):
        rc.main(["--artifacts-dir", str(CLEAN), "--package-handoff", str(tmp_path / "absent.json"),
                 "--report", str(tmp_path / "r.json")])
    assert not (tmp_path / "r.json").exists()


def test_a_stale_commit_writes_no_report(tmp_path):
    report = tmp_path / "r.json"
    assert rc.main(["--artifacts-dir", str(CLEAN), "--dashboard", str(CLEAN / "viewer.html"), "--expect-commit",
                    "different", "--package-handoff", str(handoff(tmp_path, list("abcdehj"), ["i"])),
                    "--report", str(report)]) == 1
    assert not report.exists()


def _stale(tmp_path, modes):
    return rc.main(["--artifacts-dir", str(CLEAN), "--dashboard", str(CLEAN / "viewer.html"), "--expect-commit",
                    "different", "--package-handoff", str(handoff(tmp_path, list("abcdehj"), ["i"], modes))])


def test_the_mode_the_package_hands_on_decides_whether_a_violation_blocks(tmp_path, capsys):
    assert _stale(tmp_path, MODES) == 1
    capsys.readouterr()
    assert _stale(tmp_path, {**MODES, "reconcile.f": {"gate": "G6", "mode": "detect-and-recover"}}) == 0
    assert "::warning::G6 reconcile.f" in capsys.readouterr().err


@pytest.mark.parametrize("modes", [
    None, {}, {k: v for k, v in MODES.items() if k != "reconcile.l"},
    {**MODES, "reconcile.f": {"gate": "G6", "mode": "off"}}, {**MODES, "reconcile.f": {"gate": "G5", "mode": "block"}},
    {**MODES, "reconcile.f": "block"},
])
def test_a_hand_off_without_a_valid_mode_for_each_check_fails_closed(tmp_path, modes):
    with pytest.raises(SystemExit, match="mode"):
        _stale(tmp_path, modes)
