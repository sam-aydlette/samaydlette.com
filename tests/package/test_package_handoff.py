"""The package build's hand-off and its two signature scripts (SCN-2026-078)."""

import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts" / "package"
_spec = importlib.util.spec_from_file_location("pack_package", SCRIPTS / "pack-package.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

NEW, OLD, OTHER = "https://x/package-build", "https://x/retired", "https://x/other"

# A bundle is a text file naming its signer and the sha256 it covers.
COSIGN = '''#!/usr/bin/env bash
cmd=$1; shift
while [ $# -gt 1 ]; do case "$1" in
  --bundle) b=$2; shift 2;; --certificate-identity) id=$2; shift 2;; --certificate-oidc-issuer) shift 2;; *) shift;;
esac; done
want="$(sha256sum "$1" | awk '{print $1}')"
if [ "$cmd" = sign-blob ]; then echo "$PACKAGE_SIGNER_IDENTITY $want" > "$b"; else [ "$(cat "$b")" = "$id $want" ]; fi
'''
CURL = '''#!/usr/bin/env bash
while [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done
cp "$SITE/${1#*/.well-known/}" "$o"
'''


def sha(b):
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def env(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    for name, body in (("cosign", COSIGN), ("curl", CURL)):
        (b / name).write_text(body)
        (b / name).chmod(0o755)
    return {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "SITE": str(tmp_path / "site"),
            "PACKAGE_SIGNER_IDENTITY": NEW, "RETIRED_SIGNER_IDENTITY": OLD}


def issue(tmp_path, signer, body=b'{"n": 1}\n'):
    d = tmp_path / "site" / "ocr" / "2026-Q4"
    d.mkdir(parents=True)
    bundle = f"{signer} {sha(body)}\n".encode()
    (d / "ocr.json").write_bytes(body)
    (d / "ocr.bundle").write_bytes(bundle)
    index = tmp_path / "index.json"
    index.write_text(json.dumps({"issues": [
        {"id": "2026-Q4", "files": {"ocr.json": sha(body), "ocr.bundle": sha(bundle)}}, {"id": "2027-Q1"}]}))
    return index


def resign(tmp_path, env, index):
    return subprocess.run(["bash", str(SCRIPTS / "resign-issued.sh"), str(index), str(tmp_path / "out")],
                          env=env, capture_output=True, text=True)


def verify(tmp_path, env, signer, *identities):
    f, b = tmp_path / "f.json", tmp_path / "f.bundle"
    f.write_text("{}")
    b.write_text(f"{signer} {sha(b'{}')}\n")
    return subprocess.run(["bash", str(SCRIPTS / "verify-signed.sh"), str(f), str(b), *identities],
                          env=env, capture_output=True, text=True)


def test_a_file_verifies_under_any_identity_given_and_no_other(tmp_path, env):
    assert verify(tmp_path, env, OLD, NEW, OLD).returncode == 0
    r = verify(tmp_path, env, OTHER, NEW, OLD)
    assert r.returncode == 1 and "f.json does not verify" in r.stderr


def test_an_empty_identity_is_an_error_not_a_wildcard(tmp_path, env):
    assert verify(tmp_path, env, NEW, NEW, "").returncode == 2
    assert verify(tmp_path, env, NEW).returncode == 2


def test_a_report_the_retired_signer_signed_is_signed_again_and_the_index_follows(tmp_path, env):
    index = issue(tmp_path, OLD)
    r = resign(tmp_path, env, index)
    assert r.returncode == 0, r.stderr
    assert "1 signature(s) replaced" in r.stdout
    new = (tmp_path / "out" / "2026-Q4" / "ocr.bundle").read_bytes()
    files = json.loads(index.read_text())["issues"][0]["files"]
    assert new.startswith(NEW.encode()) and files["ocr.bundle"] == sha(new)
    assert files["ocr.json"] == sha(b'{"n": 1}\n')


def test_a_report_already_signed_by_the_package_is_left_alone(tmp_path, env):
    index = issue(tmp_path, NEW)
    before = index.read_text()
    r = resign(tmp_path, env, index)
    assert r.returncode == 0 and "0 signature(s) replaced" in r.stdout
    assert index.read_text() == before and not (tmp_path / "out").exists()


def test_a_run_that_stopped_before_the_index_shipped_repairs_the_index(tmp_path, env):
    index = issue(tmp_path, NEW)
    d = json.loads(index.read_text())
    d["issues"][0]["files"]["ocr.bundle"] = sha(b"the retired signature")
    index.write_text(json.dumps(d))
    assert resign(tmp_path, env, index).returncode == 0
    served = (tmp_path / "site" / "ocr" / "2026-Q4" / "ocr.bundle").read_bytes()
    assert json.loads(index.read_text())["issues"][0]["files"]["ocr.bundle"] == sha(served)


def test_an_unknown_signer_or_a_changed_report_stops_the_run(tmp_path, env):
    index = issue(tmp_path, OTHER)
    r = resign(tmp_path, env, index)
    assert r.returncode != 0 and "does not verify" in r.stderr and not (tmp_path / "out").exists()
    (tmp_path / "site" / "ocr" / "2026-Q4" / "ocr.json").write_text("{}")
    r = resign(tmp_path, env, index)
    assert r.returncode != 0 and "does not match the signed index" in r.stderr


def test_the_package_is_what_the_manifest_lists_with_renderings_and_issues(tmp_path):
    for f in ("a.md", "ocr/2026-Q4/ocr.json", "stray.json"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("x")
    manifest = {"artifacts": [{"path": ".well-known/a.json", "signature": ".well-known/a.bundle"},
                              {"path": ".well-known/b.json"}]}
    assert mod.package_files(manifest, tmp_path) == [f"infrastructure/{f}" for f in (
        "package-manifest.json", "package-manifest.bundle", "a.json", "a.bundle", "a.md", "b.json",
        "ocr/2026-Q4/ocr.json")]


def test_a_refresh_hands_on_only_the_files_it_rebuilt(tmp_path):
    for f in ("a.md", "ocr/2026-Q4/ocr.json"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("x")
    manifest = {"artifacts": [{"path": ".well-known/a.json", "signature": ".well-known/a.bundle"},
                              {"path": ".well-known/b.json"}]}
    assert mod.package_files(manifest, tmp_path, ["a.json"]) == [f"infrastructure/{f}" for f in (
        "package-manifest.json", "package-manifest.bundle", "a.json", "a.bundle", "a.md")]
    with pytest.raises(SystemExit, match="not in the manifest: .'c.json'"):
        mod.package_files(manifest, tmp_path, ["a.json", "c.json"])


@pytest.mark.parametrize("args", [[], ["--refreshed", "a.json"], ["out", "--refreshed"], ["out", "a.json"]])
def test_the_usage_is_checked(args):
    assert mod.main(args) == 2


def test_everything_the_deploy_publishes_reaches_the_publish_job():
    """A file a system or package register says the deploy publishes is in the manifest's list or passed on beside it."""
    manifest_script = (SCRIPTS / "build-package-manifest.py").read_text()
    assert "freshness-package.json" in manifest_script
    system = json.loads((REPO / "infrastructure" / "schemas" / "freshness-system.json").read_text())
    names = [a["path"].split("/", 1)[1] for a in system["artifacts"] if "deploy" in a["published_by"]]
    assert names, "the system register lists what the deploy publishes"
    for n in names:
        assert f"infrastructure/{n}" in mod.INPUTS and f"infrastructure/{n}.bundle" in mod.INPUTS, n
