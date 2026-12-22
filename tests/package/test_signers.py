"""One register pins who signs the published evidence (data/package/signers.json).

Everything that verifies reads it through scripts/lib/_signers.py, so a change of signer is one edit. These tests
hold the reader to failing closed, and hold every other file to not keeping a pin of its own.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
READER = REPO / "scripts" / "lib" / "_signers.py"
REGISTER = REPO / "data" / "package" / "signers.json"
SIGNERS = json.loads(REGISTER.read_text())["signers"]
LITERAL = re.compile(r"\.github/workflows/([a-z0-9-]+\.yml)@refs/heads/main")


def read(*args, register=REGISTER):
    return subprocess.run([sys.executable, str(READER), str(register), *args], capture_output=True, text=True, check=False)


def test_the_reader_prints_the_registered_identities():
    r = read("identity", "deploy", "nightly")
    assert r.returncode == 0 and r.stdout.splitlines() == [SIGNERS["deploy"], SIGNERS["nightly"]]
    env = dict(line.split("=", 1) for line in read("env").stdout.splitlines())
    assert env == {"DEPLOY_SIGNER_IDENTITY": SIGNERS["deploy"], "NIGHTLY_SIGNER_IDENTITY": SIGNERS["nightly"],
                   "CERT_OIDC_ISSUER": "https://token.actions.githubusercontent.com"}


def test_an_unknown_signer_prints_no_identity():
    r = read("identity", "deploy", "someone")
    assert r.returncode == 1 and r.stdout == "" and "no signer named" in r.stderr


@pytest.mark.parametrize("change", [
    {"signers": {}},
    {"signers": {"deploy": SIGNERS["deploy"].replace("refs/heads/main", "refs/heads/other")}},
    {"signers": {"deploy": SIGNERS["deploy"] + "\nX=1"}},
    {"signers": {"deploy": "https://github.com/.+"}},
    {"signers": {"DEPLOY X": SIGNERS["deploy"]}},
    {"issuer": "https://example.com"},
    {"schema": "signers/2"},
])
def test_a_loose_or_malformed_register_fails_closed(tmp_path, change):
    bad = tmp_path / "signers.json"
    bad.write_text(json.dumps({**json.loads(REGISTER.read_text()), **change}))
    for args in (("env",), ("identity", "deploy"), ("issuer",)):
        r = read(*args, register=bad)
        assert r.returncode == 1 and r.stdout == "", (args, r.stdout)


def test_an_absent_register_fails_closed(tmp_path):
    assert read("env", register=tmp_path / "none.json").returncode == 1


def test_every_registered_signer_is_a_workflow_in_this_repository():
    for name, identity in SIGNERS.items():
        assert (REPO / ".github" / "workflows" / LITERAL.search(identity).group(1)).is_file(), name


def test_no_workflow_or_verifier_keeps_a_pin_of_its_own():
    files = [*(REPO / ".github" / "workflows").glob("*.yml"), REPO / "scripts" / "trust" / "verify-published.sh",
             REPO / "scripts" / "package" / "fetch-verified.sh", REPO / "scripts" / "trust" / "build-llms-txt.py",
             REPO / "tools" / "boundary-map" / "corroborate_checks.py"]
    for f in files:
        assert not LITERAL.search(f.read_text()), f"{f.relative_to(REPO)} pins a signer; read data/package/signers.json"


def test_a_job_that_verifies_loads_the_signers_first():
    import yaml
    seen = 0
    for wf in ("deploy-with-opa.yml", "evidence-nightly.yml"):
        for name, job in yaml.safe_load((REPO / ".github" / "workflows" / wf).read_text())["jobs"].items():
            runs = [s.get("run", "") for s in job.get("steps", [])]
            uses = [i for i, r in enumerate(runs) if "_SIGNER_IDENTITY}" in r or "${CERT_OIDC_ISSUER}" in r]
            if uses:
                load = next(i for i, r in enumerate(runs) if "_signers.py data/package/signers.json env" in r)
                assert load < uses[0], (wf, name)
                seen += 1
    assert seen == 3


@pytest.mark.parametrize("doc", ["docs/verification.md", "website/trust/index.html"])
def test_the_commands_a_reader_copies_name_a_registered_signer(doc):
    named = set(re.findall(r"https://github\.com/[\w./-]+\.yml@refs/heads/main", (REPO / doc).read_text()))
    assert named and named <= set(SIGNERS.values())
