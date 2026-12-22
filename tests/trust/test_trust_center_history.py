"""The trust center's status history is one point per day and append-only.

scripts/trust/build-trust-center-history.py derives each point from a trust center
and the KSI signal it was built from. Reconstructed points (from stored object
versions, committed as data/trust-center-history-backfill.json) fill gaps but
never overwrite a point the ledger already holds; the live point for today
replaces an earlier one from the same day.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import deploy_workflows
import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "trust" / "build-trust-center-history.py"
BACKFILL = REPO / "data" / "trust-center-history-backfill.json"
WORKFLOW = deploy_workflows.TRUST

_spec = importlib.util.spec_from_file_location("tch", SCRIPT)
tch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tch)


def tc(date="2026-12-02", sig="s1", held=10, total=10, implemented=9):
    return {"generated_at": f"{date}T13:40:00+00:00", "ksi_signal_id": sig, "commit": "c" * 40,
            "posture": {"rules": {"by_status": {"Implemented": 19, "Impractical": 36}},
                        "ksis": {"by_status": {"Implemented": implemented, "Not Demonstrated": 46 - implemented}}},
            "escalation_rate": {"rate": 0.013}, "decisions_pending": [{}, {}], "decision_log": [{}],
            "picture": [{"id": "reconciliation", "detail": f"{held} of {total} invariants held. Nothing publishes unless this passes."}]}


def sig(sid="s1"):
    return {"signal_id": sid, "system_id": "sys", "validations": [{}] * 54, "components": [{}] * 226}


def test_a_point_carries_every_trend_series():
    p = tch.point_from(tc(), sig())
    assert p == {"date": "2026-12-02", "signal_id": "s1",
                 "rules": {"Implemented": 19, "Impractical": 36},
                 "ksis": {"Implemented": 9, "Not Demonstrated": 37},
                 "escalation_rate": 0.013, "decisions_pending": 2, "decisions_recorded": 1,
                 "validations": 54, "components": 226, "invariants_held": 10, "invariants": 10}


def test_a_failing_invariant_shows_in_the_point():
    assert tch.point_from(tc(held=9), sig())["invariants_held"] == 9


def test_a_trust_center_built_from_another_inventory_fails_closed():
    with pytest.raises(SystemExit, match="different inventories"):
        tch.point_from(tc(sig="s1"), sig("s2"))


def test_a_trust_center_without_a_date_fails_closed():
    with pytest.raises(SystemExit, match="no generated_at"):
        tch.point_from({**tc(), "generated_at": None}, sig())


def test_recorded_points_win_over_reconstructed_ones_and_today_replaces_today():
    old = tch.point_from(tc("2026-11-01", implemented=5), sig())
    recon = {**old, "ksis": {"Implemented": 99}}
    earlier_today = tch.point_from(tc("2026-12-02", implemented=8), sig())
    live = tch.point_from(tc("2026-12-02", implemented=9), sig())
    merged = tch.merge([old, earlier_today], [recon], live)
    assert [p["date"] for p in merged] == ["2026-11-01", "2026-12-02"]
    assert merged[0]["ksis"] == {"Implemented": 5, "Not Demonstrated": 41}
    assert merged[1]["ksis"]["Implemented"] == 9


def test_build_appends_and_rerunning_changes_nothing(tmp_path):
    (tmp_path / "tc.json").write_text(json.dumps(tc()))
    (tmp_path / "sig.json").write_text(json.dumps(sig()))
    ledger = tmp_path / "history.json"
    ledger.write_text(json.dumps({"points": [tch.point_from(tc("2026-11-30"), sig())]}))
    points = tmp_path / "backfill.json"
    points.write_text(json.dumps({"points": [tch.point_from(tc("2026-11-29"), sig())]}))
    cmd = [sys.executable, str(SCRIPT), "build", "--trust-center", str(tmp_path / "tc.json"),
           "--ksi-signal", str(tmp_path / "sig.json"), "--history", str(ledger), "--points", str(points)]
    subprocess.run(cmd, check=True, capture_output=True)
    first = ledger.read_text()
    assert [p["date"] for p in json.loads(first)["points"]] == ["2026-11-29", "2026-11-30", "2026-12-02"]
    subprocess.run(cmd, check=True, capture_output=True)
    assert ledger.read_text() == first


def test_the_committed_reconstruction_is_well_formed():
    points = json.loads(BACKFILL.read_text())["points"]
    dates = [p["date"] for p in points]
    assert dates == sorted(set(dates)) and dates
    assert all(set(p) == set(tch.point_from(tc(), sig())) for p in points)


def test_the_deploy_builds_the_ledger_from_the_published_one_and_signs_it():
    text = WORKFLOW.read_text()
    # The published ledger is carried forward only once its signature verifies;
    # only a 404 starts afresh, and any other read failure stops the build.
    assert '"$SITE/trust-center-history.json"' in text
    assert "verify-signed.sh trust-center-history.json trust-center-history-previous.bundle" in text
    assert "refusing to carry it forward" in text and '[ "$code" = 404 ]' in text
    assert "build-trust-center-history.py build" in text
    assert "--points ../data/trust-center-history-backfill.json" in text
    assert "--bundle trust-center-history.bundle trust-center-history.json" in text


def test_carried_forward_points_are_reduced_to_the_point_shape():
    tampered = {**tch.point_from(tc("2026-11-01"), sig()), "note": "<script>", "components": "many", "ksis": {"Implemented": "9"}}
    [p] = tch.merge([tampered, {"date": "not-a-date"}], [])
    assert "note" not in p and p["components"] is None and p["ksis"] is None
    assert set(p) == set(tch.point_from(tc(), sig()))
