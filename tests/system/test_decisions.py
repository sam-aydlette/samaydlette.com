"""The decision register (data/system/decisions.json) replaces the POA&M (CR26).

Every human decision about a finding lives in one register, read by the VDR
builder, the vulnerability gate, reconciliation and the trust center through
scripts/system/_decisions.py. These tests pin:

- the loader fails closed, and every known-bad register under
  tests/system/fixtures/decisions/ stops each consumer for its own reason;
- the committed register matches its schema;
- the migration carried every POA&M item over with its disposition, dates and
  check IDs (against frozen copies of the retired sources);
- the POA&M is gone: no builder, no publish step, no freshness window, and the
  deploy deletes the published copies and fails if any is still served.
"""
import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
import deploy_workflows
import freshness_registers

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "system" / "fixtures" / "decisions"
MIG = REPO / "tests" / "system" / "fixtures" / "migration"
REGISTER = REPO / "data" / "system" / "decisions.json"
SCHEMA = REPO / "infrastructure" / "schemas" / "decisions.schema.json"

sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
import _decisions  # noqa: E402

KNOWN_BAD = [
    ("undecided.json", "an in-force decision needs decided_by"),
    ("duplicate-claim.json", "'CKV_AWS_68' is claimed by both DEC-001 and DEC-002"),
    ("closed-not-remediated.json", "a closed record's disposition must be one of"),
    ("unknown-field.json", "unknown field(s) ['reviewby']"),
]


def _env():
    return {k: v for k, v in os.environ.items() if k not in ("GATE_EVENTS_FILE", "GATE_MODES_FILE")}


# --- the loader --------------------------------------------------------------------

def test_the_committed_register_loads_and_matches_its_schema():
    reg = _decisions.load()
    assert len(reg["decisions"]) == 53  # 37 carried over from the POA&M, 16 new
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(json.loads(REGISTER.read_text()), json.loads(SCHEMA.read_text()))


@pytest.mark.parametrize("fixture,reason", KNOWN_BAD)
def test_each_known_bad_register_fails_closed_for_its_reason(fixture, reason):
    with pytest.raises(SystemExit, match="fail-closed") as exc:
        _decisions.load(FIX / fixture)
    assert reason in str(exc.value)


@pytest.mark.parametrize("fixture", [f for f, _ in KNOWN_BAD if f != "duplicate-claim.json"])
def test_the_schema_refuses_the_same_registers(fixture):
    # Uniqueness across records is the loader's alone; a schema cannot say it.
    jsonschema = pytest.importorskip("jsonschema")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(json.loads((FIX / fixture).read_text()), json.loads(SCHEMA.read_text()))


def test_a_missing_or_empty_register_fails_closed(tmp_path):
    with pytest.raises(SystemExit, match="not found"):
        _decisions.load(tmp_path / "absent.json")
    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"schema": "decisions/1", "decisions": []}))
    with pytest.raises(SystemExit, match="non-empty"):
        _decisions.load(p)


def test_a_lapsed_record_is_reported_due_and_still_resolves_by_id():
    reg = _decisions.load(REPO / "tests" / "system" / "fixtures" / "dispositions" / "register-lapsed.json")
    assert [r["id"] for r in _decisions.review_due(reg, today=date(2026, 11, 4))] == ["DEC-003"]
    assert _decisions.review_due(reg, today=date(2025, 6, 1)) == []


def test_a_former_poam_id_resolves_to_its_record():
    by_id = _decisions.by_any_id(_decisions.load())
    assert by_id["POAM-007"]["id"] == "DEC-007" and by_id["DEC-007"] is by_id["POAM-007"]


@pytest.mark.parametrize("fixture,reason", KNOWN_BAD)
def test_every_consumer_stops_on_a_known_bad_register(tmp_path, fixture, reason):
    bad = str(FIX / fixture)
    runs = {
        "vdr builder": [sys.executable, str(REPO / "scripts" / "package" / "build-vdr-report.py"), "--decisions", bad,
                        "--output", str(tmp_path / "vdr.json"), "--md-output", ""],
        "vulnerability gate": [sys.executable, str(REPO / "scripts" / "system" / "vuln-gate.py"), "--findings",
                               str(_findings(tmp_path)), "--register", bad],
        "reconciliation": [sys.executable, str(REPO / "scripts" / "package" / "reconcile-package.py"), "--artifacts-dir",
                           str(REPO / "tests" / "system" / "fixtures" / "clean"), "--decisions", bad],
    }
    for name, cmd in runs.items():
        r = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, env=_env())
        assert r.returncode != 0, name
        assert reason in r.stderr, f"{name}: {r.stderr[-400:]}"
    assert not (tmp_path / "vdr.json").exists()


def test_the_trust_center_and_ocr_read_the_register_through_the_same_loader():
    # Both read their other inputs first, so they are not driven from a bad
    # register alone above; they call the loader the other consumers do. The
    # trust center reads it through its package inputs (build-trust-center-inputs.py).
    for script in ("package/build-trust-center-inputs.py", "package/build-ocr.py"):
        assert "_decisions.load(" in (REPO / "scripts" / script).read_text(), script
    assert "decision-log.json" in (REPO / "scripts" / "trust" / "build-trust-center.py").read_text()


def _findings(tmp_path):
    p = tmp_path / "findings.json"
    p.write_text("[]")
    return p


# --- the migration -----------------------------------------------------------------

POAM_TO_DISPOSITION = {"false-positive": "false-positive", "configuration": "risk-accepted",
                       "operational-requirement": "operational-requirement", "closed": "remediated"}


# A record may be extended after the migration (a later decision widening its
# scope, e.g. to a Security Hub control on more resources), so these check that
# nothing migrated was lost or changed: the migrated justification still opens
# the record, the migrated resources still lead its list, and every migrated
# check ID still resolves to the same record.
MIGRATED_ON = "2026-11-04"  # the date in poam-items-2026-11-04.json

# Migrated records the operator has since corrected, and what may differ. DEC-009
# (2026-12-04): its justification said "Single S3 origin", untrue since the API
# origin was added, and it also covered CKV_AWS_86, which is CloudFront access
# logging, not origin failover (now DEC-051).
# DEC-004 and DEC-008 (2026-12-24): each also covered a check about something else
# (security group descriptions; the minimum TLS version), which is back on.
CORRECTED = {"DEC-009": {"justification": True, "check_ids": {"CKV_AWS_86"}},
             "DEC-004": {"check_ids": {"CKV_AWS_23"}}, "DEC-008": {"check_ids": {"CKV_AWS_174"}}}
# Reclassified false-positive -> risk-accepted on 2026-12-15 (operator decision: a false
# positive is a finding whose statement is wrong; a true finding declined for design or
# cost is an accepted risk). Each record keeps its justification and appends the update.
RECLASSIFIED = {"DEC-003", "DEC-004", "DEC-008", "DEC-012", "DEC-014", "DEC-015", "DEC-028", "DEC-029", "DEC-030",
                "DEC-043"}


def test_every_poam_item_landed_in_the_register_with_its_decision():
    items = json.loads((MIG / "poam-items-2026-11-04.json").read_text())["items"]
    by_former = {r["former_id"]: r for r in _decisions.load()["decisions"] if r.get("former_id")}
    assert set(by_former) == {i["id"] for i in items}
    for i in items:
        r = by_former[i["id"]]
        assert r["id"] == "DEC-" + i["id"].split("-")[1], i["id"]
        # A record migrated in force may since have been closed as remediated,
        # on a date after the migration; anything else must match the POA&M.
        closed_later = (i["category"] != "closed" and r["status"] == "closed" and r["disposition"] == "remediated"
                        and str(r.get("closed_on") or "") > MIGRATED_ON)
        if not closed_later:
            expected = "risk-accepted" if r["id"] in RECLASSIFIED else POAM_TO_DISPOSITION[i["category"]]
            assert r["disposition"] == expected, i["id"]
            assert r["status"] == ("closed" if i["category"] == "closed" else "in-force"), i["id"]
        assert r["title"] == i["title"], i["id"]
        if not CORRECTED.get(r["id"], {}).get("justification"):
            assert r["justification"].startswith(i["description"]), i["id"]
        for k in ("decided_by", "decided_on", "review_by", "original_detection_date"):
            assert r.get(k) == i.get(k), (i["id"], k)
        migrated_resources = i.get("asset_identifiers", [])
        assert r["applies_to"]["resources"][:len(migrated_resources)] == migrated_resources, i["id"]


def test_the_check_maps_are_the_ones_the_poam_held():
    frozen = json.loads((MIG / "check-maps-2026-11-04.json").read_text())
    reg = _decisions.load()
    migrated = {r["id"] for r in reg["decisions"] if r.get("former_id")}
    accepted, false_pos = ({c: d for c, d in m.items() if d in migrated} for m in _decisions.check_maps(reg))
    dropped = {(c, d) for d, f in CORRECTED.items() for c in f.get("check_ids", ())}
    rename = lambda m: {c: "DEC-" + p.split("-")[1] for c, p in m.items()  # noqa: E731
                        if (c, "DEC-" + p.split("-")[1]) not in dropped}
    assert rename(frozen["risk_accepted"]).items() <= accepted.items()
    was_fp = rename(frozen["false_positive"])
    assert {c: d for c, d in was_fp.items() if d not in RECLASSIFIED}.items() <= false_pos.items()
    assert {c: d for c, d in was_fp.items() if d in RECLASSIFIED}.items() <= accepted.items()


def test_the_only_new_records_are_the_known_sixteen():
    new = [r for r in _decisions.load()["decisions"] if not r.get("former_id")]
    assert [(r["id"], r["disposition"], r["applies_to"]["vuln_ids"]) for r in new] == [
        ("DEC-039", "false-positive", ["zap-10099"]), ("DEC-040", "false-positive", ["zap-10036-2"]),
        ("DEC-041", "accepted", ["access-analyzer-20ea0634-7fe0-4393-97f2-54ad79e36462",
                                 "access-analyzer-c471f183-d7c4-4d8e-8577-0569f2f2bb1e",
                                 "access-analyzer-d5125db0-4daf-4b87-af6a-6a2432b98664"]),
        ("DEC-042", "risk-accepted", []), ("DEC-043", "risk-accepted", []),
        # The Security Hub triage (2026-11-23), keyed by Security Hub control ID.
        ("DEC-044", "risk-accepted", []), ("DEC-045", "risk-accepted", []), ("DEC-046", "risk-accepted", []),
        ("DEC-047", "risk-accepted", []), ("DEC-048", "risk-accepted", []), ("DEC-049", "risk-accepted", []),
        ("DEC-050", "remediated", ["guardduty-Policy-IAMUser-RootCredentialUsage-2026-11-23"]),
        # CloudFront access logs delivered by standard logging v2 (2026-12-04).
        ("DEC-051", "false-positive", []),
        # Root sign-in to remove the operator user's lost MFA device (SCN-2026-026).
        ("DEC-052", "accepted", ["guardduty-Policy-IAMUser-RootCredentialUsage-2026-12-10"]),
        ("DEC-053", "accepted", ["guardduty-Policy-IAMUser-RootCredentialUsage-2026-12-15"]),
        ("DEC-054", "accepted", ["access-analyzer-a1ff8e4f-9cb6-44da-8307-c71c5e63d77e"])]
    assert all(r["decided_by"] == "Sam Aydlette" for r in new)


# --- the POA&M is retired ----------------------------------------------------------

def test_the_poam_is_neither_built_nor_published_nor_watched():
    assert not (REPO / "scripts" / "build-oscal-poam.py").exists()
    assert not (REPO / "data" / "poam-items.json").exists() and not (REPO / "docs" / "poam.md").exists()
    assert not (REPO / "data" / "vuln-dispositions.json").exists()
    for wf in ("deploy-with-opa.yml", "evidence-nightly.yml"):
        text = (REPO / ".github" / "workflows" / wf).read_text()
        assert "build-oscal-poam" not in text and "poam-items" not in text, wf
    fresh = freshness_registers.merged()
    assert not [a for a in fresh["artifacts"] if "oscal-poam" in a["path"]]
    assert "oscal-poam" not in (REPO / "scripts" / "trust" / "verify-published.sh").read_text()


def test_external_verification_reads_the_register_at_the_published_commit():
    # Not the verifier's working copy: the register the published set was built with.
    text = (REPO / "scripts" / "trust" / "verify-published.sh").read_text()
    assert 'git -C "$SCRIPTS/../.." show "$commit:data/system/decisions.json"' in text
    assert "'^[0-9a-f]{40}$'" in text and '--decisions "$work/decisions.json"' in text


def test_the_deploy_deletes_the_published_poam_and_fails_if_it_is_still_served():
    steps = deploy_workflows.steps()
    retired = "oscal-poam.json oscal-poam.bundle oscal-poam.json.intoto.jsonl"
    publish = next(s for s in steps if 'aws s3 rm "s3://$BUCKET_NAME/.well-known/$retired"' in s.get("run", ""))
    check = next(s for s in steps if "retired artifact still published" in s.get("run", ""))
    assert retired in publish["run"] and retired in check["run"]
    # Only a 404 counts as gone; any other error fails the round-trip.
    assert "'(404)'" in check["run"] and "could not confirm" in check["run"]
    # One step deletes, then looks.
    run = publish["run"]
    assert publish is check and run.index("aws s3 rm") < run.index("aws s3api head-object")


def test_a_migrated_record_closed_before_the_migration_date_still_fails(monkeypatch):
    real = _decisions.load()
    fake = json.loads(json.dumps(real))
    r = next(x for x in fake["decisions"] if x["id"] == "DEC-025")
    r.update(status="closed", disposition="remediated", closed_on="2026-11-01")
    monkeypatch.setattr(_decisions, "load", lambda *a, **k: fake)
    with pytest.raises(AssertionError):
        test_every_poam_item_landed_in_the_register_with_its_decision()


def test_a_reclassified_record_keeps_its_history_and_states_its_residual():
    by_id = {r["id"]: r for r in _decisions.load()["decisions"]}
    for i in sorted(RECLASSIFIED):
        r = by_id[i]
        assert r["disposition"] == "risk-accepted" and r["accepted_by"] == "role:senior-official", i
        assert "Update 2026-12-15: reclassified from false-positive to risk-accepted" in r["justification"], i
        assert "Residual:" in r["justification"], i


def test_an_impractical_record_is_not_called_accepted_and_the_register_says_acceptance_is_mock():
    reg = _decisions.load()
    by_id = {r["id"]: r for r in reg["decisions"]}
    for i in ("DEC-007", "DEC-026"):
        assert "Impractical (" in by_id[i]["justification"] and "accepted_by" not in by_id[i], i
    assert "mock" in reg["acceptance_note"] and "No authorizing official has accepted any risk" in reg["acceptance_note"]


def test_no_decision_switches_off_the_tls_or_security_group_checks():
    accepted, false_pos = _decisions.check_maps(_decisions.load())
    skips = (REPO / ".checkov.yaml").read_text()
    for check in ("CKV_AWS_174", "CKV_AWS_23"):
        assert check not in accepted and check not in false_pos and f"- {check}" not in skips, check
