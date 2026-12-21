"""VDR-CSO-AKE: the pre-apply KEV gate (scripts/system/kev-preapply-gate.py) stops a
deploy before `terraform apply` when a scanned package has a Known Exploited
Vulnerability, and when it cannot read what it would match."""

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "scripts" / "system" / "kev-preapply-gate.py"
FIX = REPO / "tests" / "system" / "fixtures" / "gates" / "ake-kev"


def _run(kev, *grype):
    r = subprocess.run([sys.executable, str(GATE), "--kev", str(kev), "--grype", *map(str, grype)],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def _scan(tmp_path, name, *matches):
    p = tmp_path / name
    p.write_text(json.dumps({"matches": list(matches)}))
    return p


def _match(vid, related=(), pkg="a", version="1"):
    return {"vulnerability": {"id": vid}, "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": pkg, "version": version}}


def test_a_kev_in_a_scanned_package_stops_the_deploy_and_names_it():
    code, out = _run(FIX / "kev.json", FIX / "grype.json")
    assert code == 1
    assert "G1 preapply.kev: CVE-2099-0001 in a@1 (grype.json)" in out
    assert "Nothing was applied" in out


def test_a_kev_grype_relates_to_a_ghsa_match_also_stops_it(tmp_path):
    scan = _scan(tmp_path, "grype-js.json", _match("GHSA-xxxx-yyyy-zzzz", related=["CVE-2099-0001"], pkg="b"))
    code, out = _run(FIX / "kev.json", scan)
    assert code == 1 and "CVE-2099-0001 in b@1 (grype-js.json)" in out


def test_no_kev_among_the_matches_passes(tmp_path):
    clean = _scan(tmp_path, "grype-python.json", _match("CVE-2099-0002"), _match("GHSA-aaaa-bbbb-cccc"))
    empty = _scan(tmp_path, "grype-lambda.json")
    code, out = _run(FIX / "kev.json", clean, empty)
    assert code == 0, out
    assert "2 scan(s), no Known Exploited Vulnerability" in out


def test_an_input_it_cannot_read_fails_closed(tmp_path):
    clean = _scan(tmp_path, "grype.json", _match("CVE-2099-0002"))
    (tmp_path / "empty-kev.json").write_text(json.dumps({"vulnerabilities": []}))
    (tmp_path / "no-matches.json").write_text(json.dumps({"descriptor": {}}))
    for kev, scans, why in [
        (tmp_path / "absent.json", [clean], "could not be read"),
        (tmp_path / "empty-kev.json", [clean], "lists no vulnerabilities"),
        (FIX / "kev.json", [clean, tmp_path / "absent-scan.json"], "could not be read"),
        (FIX / "kev.json", [tmp_path / "no-matches.json"], "has no matches[]"),
    ]:
        code, out = _run(kev, *scans)
        assert code == 1 and why in out, (kev, scans, out)
