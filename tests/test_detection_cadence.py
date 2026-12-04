"""Detection cadence (VDR-TFR-PCD, VDR-TFR-PDD, VDR-TFR-PSD, VER-TFR-MRH).

Class C asks for detection on resources not likely to drift at least monthly,
on resources likely to drift at least every 14 days, on representative samples
at least every 3 days, and for the vulnerability history at least every 14
days. This system scans every resource on each VDR build instead of sampling or
classing by drift, so one window covers all of them: the VDR is built only
after the detection gate (G7) passes, and its freshness window pages the
operator when it lapses. These tests hold that window, and the ZAP report's
age limit, inside the strictest cadence.
"""

import copy
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CONFIG = REPO / "infrastructure" / "schemas" / "freshness-config.json"
WORKFLOWS = REPO / ".github" / "workflows"

# The strictest cadence among the rules above (VDR-TFR-PSD: every 3 days).
STRICTEST_HOURS = 72
# The artifacts a lapse in detection would leave stale.
DETECTION_ARTIFACTS = (".well-known/vdr-report.json", ".well-known/vdr-history.json")


def too_slow(config):
    """Detection artifacts whose freshness window is missing or exceeds the strictest cadence."""
    windows = {a["path"]: a.get("max_age_hours") for a in config["artifacts"]}
    return [p for p in DETECTION_ARTIFACTS
            if not isinstance(windows.get(p), (int, float)) or windows[p] > STRICTEST_HOURS]


def test_every_detection_artifact_must_be_fresher_than_the_strictest_cadence():
    assert too_slow(json.loads(CONFIG.read_text())) == []


def test_a_window_longer_than_three_days_or_no_window_is_caught():
    config = json.loads(CONFIG.read_text())
    slow = copy.deepcopy(config)
    for a in slow["artifacts"]:
        if a["path"] == ".well-known/vdr-report.json":
            a["max_age_hours"] = STRICTEST_HOURS + 24
    assert too_slow(slow) == [".well-known/vdr-report.json"]
    gone = copy.deepcopy(config)
    gone["artifacts"] = [a for a in gone["artifacts"] if a["path"] != ".well-known/vdr-history.json"]
    assert too_slow(gone) == [".well-known/vdr-history.json"]


def test_no_workflow_loosens_the_14_day_zap_limit():
    # build-vdr-report.py fails on a ZAP report older than --zap-max-age-days,
    # default 14 (VDR-TFR-PDD); test_gate_modes' zap-stale case shows it fails.
    overrides = [f.name for f in WORKFLOWS.glob("*.yml")
                 if any("--zap-max-age-days" in line.split("#", 1)[0] for line in f.read_text().splitlines())]
    assert overrides == []
