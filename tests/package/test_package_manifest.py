"""The package manifest (scripts/package/build-package-manifest.py).

Pins:
- the deploy lists every package artifact in the freshness register, and only those: no trust or runtime
  artifact, and not the manifest itself; a missing one stops the build;
- each entry's sha256 is of the file built, so a changed byte changes the manifest;
- the output validates against infrastructure/schemas/package-manifest.schema.json;
- the nightly refreshes only the files it names and carries every other entry forward unchanged; it refuses a
  file the nightly does not publish, an entry it can neither build nor carry, and a published manifest for a
  different inventory;
- every file the nightly may refresh is one its role may write (infrastructure/bootstrap/evidence-nightly.tf).
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "package" / "build-package-manifest.py"
SCHEMA = REPO / "infrastructure" / "schemas" / "package-manifest.schema.json"
sys.path.insert(0, str(REPO / "scripts" / "lib"))
from _freshness import load_freshness_config  # noqa: E402

spec = importlib.util.spec_from_file_location("build_package_manifest", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

CFG = load_freshness_config(*mod.REGISTERS, layers=("system", "package"))
REGS = mod.carried_registers()
COMMIT = "a" * 40
NIGHTLY = ["vdr-report.json", "vdr-report.json.intoto.jsonl", "vdr-trend.json", "vdr-detail-report.json", "vdr-accepted-vulnerabilities.json",
           "vdr-history.json", "vdr-monthly.json", "ksi-metrics.json"]


def names(cfg=CFG):
    return [a["path"].split("/", 1)[1] for a in mod.package_artifacts(cfg)]


@pytest.fixture
def built(tmp_path):
    for n in names():
        body = json.dumps({"schema_version": "1.2.3", "name": n}) if n.endswith(".json") else f"body of {n}"
        (tmp_path / n).write_text(body)
    return tmp_path


def deploy(d):
    return mod.build(CFG, REGS, d, "deploy", "sig-1", COMMIT)


def test_the_deploy_lists_every_package_artifact_and_only_those(built):
    m = deploy(built)
    paths = [e["path"] for e in m["artifacts"]]
    assert paths == sorted(paths)
    assert {p.split("/", 1)[1] for p in paths} == set(names())
    assert all(e["generator"].startswith("scripts/package/") for e in m["artifacts"])
    assert ".well-known/package-manifest.json" not in paths
    assert ".well-known/trust-center.json" not in paths
    assert ".well-known/ksi-signal-runtime.json" not in paths
    assert {"ksi-signal.json", "vdr-report.json", "security-decision-record.json"} <= set(names())


def test_each_entry_carries_its_window_signature_and_schema_version(built):
    by_path = {a["path"]: a for a in CFG["artifacts"]}
    for e in deploy(built)["artifacts"]:
        a = by_path[e["path"]]
        assert e["max_age_hours"] == a["max_age_hours"] and e["cadence"] == a["cadence"]
        assert e.get("signature") == a.get("signature")
        if e["path"].endswith(".json"):
            assert e["schema_version"] == "1.2.3"


def test_the_manifest_validates_against_its_schema(built):
    schema = json.loads(SCHEMA.read_text())
    errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(deploy(built)))
    assert not errors, [e.message for e in errors]


def test_a_changed_byte_changes_its_hash(built):
    before = {e["path"]: e["sha256"] for e in deploy(built)["artifacts"]}
    (built / "vdr-report.json").write_text('{"tampered": true}')
    after = {e["path"]: e["sha256"] for e in deploy(built)["artifacts"]}
    changed = [p for p in before if before[p] != after[p]]
    assert changed == [".well-known/vdr-report.json"]


def test_the_deploy_fails_when_a_package_artifact_was_not_built(built):
    (built / "cbom.json").unlink()
    with pytest.raises(SystemExit, match="cbom.json was not built"):
        deploy(built)


def test_the_nightly_refreshes_what_it_published_and_carries_the_rest(built, tmp_path_factory):
    previous = deploy(built)
    (built / "vdr-report.json").write_text('{"schema_version": "1.2.3", "refreshed": true}')
    (built / "cbom.json").write_text('{"changed": "but not published by the nightly"}')
    m = mod.build(CFG, REGS, built, "nightly", "sig-1", COMMIT, ["vdr-report.json"], previous)
    old = {e["path"]: e for e in previous["artifacts"]}
    new = {e["path"]: e for e in m["artifacts"]}
    assert new.keys() == old.keys()
    assert new[".well-known/vdr-report.json"]["sha256"] != old[".well-known/vdr-report.json"]["sha256"]
    assert all(new[p] == old[p] for p in new if p != ".well-known/vdr-report.json")
    assert m["built_by"] == "nightly"


def test_the_nightly_refuses_a_file_it_does_not_publish(built):
    with pytest.raises(SystemExit, match="not published by the nightly"):
        mod.build(CFG, REGS, built, "nightly", "sig-1", COMMIT, ["cbom.json"], deploy(built))


def test_the_nightly_refuses_a_name_that_is_not_a_package_artifact(built):
    with pytest.raises(SystemExit, match="not package artifacts"):
        mod.build(CFG, REGS, built, "nightly", "sig-1", COMMIT, ["trust-center.json"], deploy(built))


def test_the_nightly_refuses_an_entry_it_can_neither_build_nor_carry(built):
    previous = deploy(built)
    previous["artifacts"] = [e for e in previous["artifacts"] if e["path"] != ".well-known/cbom.json"]
    with pytest.raises(SystemExit, match="cbom.json is neither refreshed"):
        mod.build(CFG, REGS, built, "nightly", "sig-1", COMMIT, ["vdr-report.json"], previous)


def test_the_nightly_cli_refuses_a_manifest_for_another_inventory(built, tmp_path, monkeypatch):
    prev = tmp_path / "prev.json"
    prev.write_text(json.dumps(deploy(built) | {"signal_id": "sig-0"}))
    (built / "ksi-signal.json").write_text(json.dumps({"signal_id": "sig-1"}))
    monkeypatch.chdir(built)
    monkeypatch.setattr(sys, "argv", ["x", "--by", "nightly", "--previous", str(prev), "--refreshed",
                                      "vdr-report.json", "--commit", COMMIT, "--output", str(tmp_path / "m.json")])
    with pytest.raises(SystemExit, match="is for sig-0, this run's inventory is sig-1"):
        mod.main()


def test_the_files_the_nightly_publishes_are_ones_its_role_may_write():
    nightly = [a["path"].split("/", 1)[1] for a in mod.package_artifacts(CFG) if "nightly" in a["published_by"]]
    assert sorted(nightly) == sorted(NIGHTLY)
    tf = (REPO / "infrastructure" / "bootstrap" / "evidence-nightly.tf").read_text()
    grants = re.findall(r'"arn:aws:s3:::\$\{var\.domain_name\}/\.well-known/([^"]+)"', tf)
    def writable(name):
        return any(name == g or (g.endswith("*") and name.startswith(g[:-1])) for g in grants)
    for n in nightly + ["package-manifest.json", "package-manifest.bundle"]:
        assert writable(n), n
    assert "package-manifest*" not in grants, "the manifest is granted by exact key, never a prefix"


def test_the_manifest_carries_the_upstream_registers_unchanged(built):
    m = deploy(built)
    assert [r["register"] for r in m["freshness"]] == [json.loads(p.read_text()) for p in mod.REGISTERS]
    assert [r["register"]["layer"] for r in m["freshness"]] == ["system", "package"]
    assert [r["sha256"] for r in m["freshness"]] == [mod.sha256_file(p) for p in mod.REGISTERS]


def test_the_nightly_adds_the_registers_to_a_manifest_published_without_them(built):
    """The first nightly after this change carries forward a 1.0.0 manifest, which has no registers."""
    old = deploy(built)
    del old["freshness"]
    m = mod.build(CFG, REGS, built, "nightly", "sig-1", COMMIT, NIGHTLY, old)
    assert m["freshness"] == REGS and len(m["artifacts"]) == len(old["artifacts"])
