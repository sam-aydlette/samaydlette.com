"""The external verifier checks every signature in the governed publish list.

scripts/trust/verify-published.sh reads the list through published-set.py and accepts
each signature only from a workflow the config says publishes the artifact.
These tests run the real script over a local copy of the site with a fake
cosign that accepts exactly the identity each bundle was "signed" with.
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import freshness_registers

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "trust" / "verify-published.sh"
DEPLOY = "https://github.com/sam-aydlette/samaydlette.com/.github/workflows/deploy-with-opa.yml@refs/heads/main"
NIGHTLY = "https://github.com/sam-aydlette/samaydlette.com/.github/workflows/evidence-nightly.yml@refs/heads/main"

pytestmark = pytest.mark.skipif(not (shutil.which("jq") and shutil.which("curl")), reason="needs jq and curl")


def _signed():
    with tempfile.TemporaryDirectory() as d:
        manifest = freshness_registers.write_manifest(Path(d) / "package-manifest.json")
        out = subprocess.run([sys.executable, str(REPO / "scripts" / "trust" / "published-set.py"), "signed",
                              "--manifest", str(manifest)], capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.splitlines()]


def _site(tmp_path, signer=None, skip=()):
    """Every signed artifact and its signature. A signature file holds the
    identity that 'signed' it: the first workflow that publishes it, unless
    `signer` overrides it for that artifact."""
    site = tmp_path / "site"
    site.mkdir()
    for art, sig, _kind, signers, _need in _signed():
        if art in skip:
            continue
        (site / art).write_text("{}")
        who = (signer or {}).get(art) or signers.split(",")[0]
        (site / sig).write_text(DEPLOY if who == "deploy" else NIGHTLY)
    freshness_registers.write_manifest(site / "package-manifest.json")
    return site


def _run(tmp_path, site):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "cosign").write_text("""#!/bin/bash
while [ $# -gt 0 ]; do
  case "$1" in --bundle) bundle=$2; shift ;; --certificate-identity) id=$2; shift ;; esac; shift
done
[ "$(cat "$bundle")" = "$id" ]
""")
    (b / "cosign").chmod(0o755)
    env = {"PATH": f"{b}:/usr/local/bin:/usr/bin:/bin", "HOME": str(tmp_path)}
    out = subprocess.run(["bash", str(SCRIPT), f"file://{site}"], capture_output=True, text=True, env=env, check=False)
    section = out.stdout.split("== 1.", 1)[-1].split("== 2.", 1)[0]
    return out, [line.strip() for line in section.splitlines() if line.strip().startswith(("PASS", "FAIL", "SKIP"))]


def test_every_listed_signature_is_checked_against_its_publisher(tmp_path):
    rows = _signed()
    assert len(rows) == 31
    _, lines = _run(tmp_path, _site(tmp_path))
    sig_lines = [line for line in lines if "bound to the published inventory" not in line]
    assert len(sig_lines) == 31 and all(line.startswith("PASS") for line in sig_lines), sig_lines
    assert "PASS  vdr-status.json signed by the pinned nightly workflow on main" in sig_lines


def test_the_vdr_family_verifies_whichever_workflow_signed_it_last(tmp_path):
    site = _site(tmp_path, signer={"vdr-report.json": "nightly", "vdr-trend.json": "deploy"})
    _, lines = _run(tmp_path, site)
    assert not [line for line in lines if line.startswith("FAIL") and "bound" not in line]


@pytest.mark.parametrize("art, wrong", [
    ("vdr-status.json", "deploy"),       # the beacon earns KSI credit: nightly only
    ("trust-center.json", "nightly"),    # deploy-only artifacts: deploy only
    ("availability.json", "nightly"),    # one the verifier did not check before
])
def test_a_signature_from_a_workflow_that_does_not_publish_it_fails(tmp_path, art, wrong):
    out, lines = _run(tmp_path, _site(tmp_path, signer={art: wrong}))
    assert f"FAIL  {art} signature" in lines
    assert out.returncode == 1


def test_an_unpublished_corroboration_is_skipped_not_passed(tmp_path):
    _, lines = _run(tmp_path, _site(tmp_path, skip={"boundary-corroboration.json"}))
    assert "SKIP  boundary-corroboration.json (not published)" in lines
    assert not any("boundary-corroboration.json signed" in line for line in lines)


def test_a_missing_required_artifact_stops_the_verifier(tmp_path):
    out, _ = _run(tmp_path, _site(tmp_path, skip={"policy-index.json"}))
    assert out.returncode == 1 and "could not fetch" in out.stderr and "policy-index.json" in out.stderr


def _issued_site(tmp_path, tamper=False):
    """A site with one issued quarterly report: a frozen JSON file, its
    signature and a Markdown rendering, listed with their SHA-256s."""
    import hashlib
    import json
    site = _site(tmp_path)
    snap = site / "ocr" / "2026-Q4"
    snap.mkdir(parents=True)
    files = {"ongoing-certification-report.json": '{"x": 1}', "ongoing-certification-report.bundle": DEPLOY,
             "ongoing-certification-report.md": "# OCR\n"}
    for name, text in files.items():
        (snap / name).write_text(text)
    index = {"schema": "ocr-issues/1", "issues": [
        {"id": "2026-Q4", "due": "2026-11-15", "issued_on": "2026-11-18", "period_from": "2026-11-04",
         "period_to": "2026-11-18",
         "files": {n: hashlib.sha256(t.encode()).hexdigest() for n, t in files.items()}}]}
    (site / "ocr-issues.json").write_text(json.dumps(index))
    if tamper:
        (snap / "ongoing-certification-report.md").write_text("# edited after issue\n")
    return site


def _issued_lines(out):
    section = out.stdout.split("== 6.", 1)[-1].split("== Scope", 1)[0]
    return [line.strip() for line in section.splitlines() if line.strip().startswith(("PASS", "FAIL"))]


def test_an_issued_snapshot_that_matches_its_signed_index_passes(tmp_path):
    out, _ = _run(tmp_path, _issued_site(tmp_path))
    lines = _issued_lines(out)
    assert len(lines) == 2 and all(line.startswith("PASS") for line in lines), lines


def test_a_snapshot_file_changed_after_issue_fails(tmp_path):
    out, _ = _run(tmp_path, _issued_site(tmp_path, tamper=True))
    assert any(line.startswith("FAIL") and "differs from the SHA-256" in line for line in _issued_lines(out))
    assert out.returncode != 0


def test_each_published_notification_is_checked_against_fedramps_scn_schema(tmp_path):
    """SCN-CSO-INF: the verifier validates every notification, and an invalid one fails it."""
    import json
    built = tmp_path / "built"
    built.mkdir()
    signal = built / "ksi-signal.json"
    signal.write_text('{"signal_id": "sig-1"}')
    subprocess.run([sys.executable, str(REPO / "scripts" / "package" / "build-scn.py"), "--ksi-signal", str(signal),
                    "--output", str(built / "n.json"), "--md-output", str(built / "n.md"),
                    "--atom-output", str(built / "n.atom")], check=True, capture_output=True)
    doc = json.loads((built / "n.json").read_text())
    ok_line = "PASS  every significant change notification validates against FedRAMP's SCN schema"

    (tmp_path / "good").mkdir()
    (tmp_path / "bad").mkdir()
    site = _site(tmp_path / "good")
    (site / "significant-change-notifications.json").write_text(json.dumps(doc))
    out, _ = _run(tmp_path / "good", site)
    assert ok_line in out.stdout, out.stdout.split("== 4.", 1)[-1][:2000]

    del doc["notifications"][0]["changeType"]
    site = _site(tmp_path / "bad")
    (site / "significant-change-notifications.json").write_text(json.dumps(doc))
    out, _ = _run(tmp_path / "bad", site)
    assert ok_line not in out.stdout
    assert "FAIL  significant-change-notifications.json has no notifications, or one fails" in out.stdout


def _manifest_site(tmp_path, tamper=False, signal_id="sig-1"):
    """A served package whose manifest lists two files by sha256."""
    site = _site(tmp_path)
    (site / "ksi-signal.json").write_text(json.dumps({"signal_id": "sig-1"}))
    entries = []
    for name in ("vdr-report.json", "cbom.json"):
        body = json.dumps({"name": name})
        (site / name).write_text(body)
        entries.append({"path": ".well-known/" + name, "sha256": hashlib.sha256(body.encode()).hexdigest()})
    carried = json.loads((site / "package-manifest.json").read_text())["freshness"]
    (site / "package-manifest.json").write_text(json.dumps({"signal_id": signal_id, "freshness": carried, "artifacts": entries}))
    if tamper:
        (site / "cbom.json").write_text(json.dumps({"name": "changed after the manifest was signed"}))
    return site


def _manifest_line(tmp_path, site):
    out, _ = _run(tmp_path, site)
    return [line.strip() for line in out.stdout.splitlines() if "package-manifest.json" in line and
            ("served" in line or "match" in line) and line.strip().startswith(("PASS", "FAIL"))]


def test_the_manifest_matches_the_package_it_was_served_with(tmp_path):
    assert _manifest_line(tmp_path, _manifest_site(tmp_path)) == [
        "PASS  package-manifest.json matches every package file served and the published inventory"]


@pytest.mark.parametrize("kw", [{"tamper": True}, {"signal_id": "sig-0"}])
def test_a_changed_file_or_another_inventory_fails_the_manifest_check(tmp_path, kw):
    assert _manifest_line(tmp_path, _manifest_site(tmp_path, **kw)) == [
        "FAIL  package-manifest.json does not match the served package"]
