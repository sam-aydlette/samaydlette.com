"""One publish list (scripts/trust/published-set.py).

The deploy's redaction gate (scripts/system/run-gates.sh redaction, its pre-publish
stage), upload and round-trip check all read the governed freshness config
through published-set.py. These tests run the real gate and workflow steps
against a fake `aws`, so a step that stops reading the list, or a list that
names a file the build did not make, fails here.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import deploy_workflows
import freshness_registers

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = deploy_workflows.TRUST
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import _freshness  # noqa: E402

UPLOAD = "Publish all signed artifacts to /.well-known/"
ROUND_TRIP = "Post-publish round-trip verify"


def _run_block(name):
    text = WORKFLOW.read_text()
    step = text[text.index(f"- name: {name}"):]
    step = step[:step.find("\n    - name:")]
    lines = []
    for line in step.split("run: |", 1)[1].splitlines()[1:]:
        if line.strip() and not line.startswith(" " * 8):
            break
        lines.append(line[8:])
    return "\n".join(lines) + "\n"


def _build(tmp_path, skip=()):
    """A build directory holding every file the deploy publishes, as the
    workflow lays it out: infrastructure/ beside scripts/."""
    infra = tmp_path / "infrastructure"
    (infra / "schemas").mkdir(parents=True)
    (tmp_path / "scripts").symlink_to(REPO / "scripts")
    cfg = freshness_registers.merged()
    for a in cfg["artifacts"]:
        if "deploy" not in a["published_by"]:
            continue
        name = a["path"].rsplit("/", 1)[-1]
        names = [name, (a.get("signature") or "").rsplit("/", 1)[-1]]
        names += [name.removesuffix(".json") + ".md"] if a.get("markdown") else []
        names += [a["json_schema"]] if "json_schema" in a else []
        for n in filter(None, names):
            if n not in skip:
                (infra / n).write_text(json.dumps({"file": n}))
    freshness_registers.write_manifest(infra / "package-manifest.json")
    return infra


def _bin(tmp_path, served=None):
    """Fake aws. `aws s3 cp SRC s3://...` records the upload;
    `aws s3 cp s3://B/KEY -` prints `served[KEY]` (the round trip)."""
    b = tmp_path / "bin"
    b.mkdir()
    (b / "aws").write_text(f"""#!/bin/bash
if [ "$1 $2" = "s3 cp" ] && [ "$4" = "-" ]; then cat "{tmp_path}/served/${{3#s3://B/}}"; exit; fi
if [ "$1 $2" = "s3 cp" ]; then printf '%s\\t%s\\t%s\\t%s\\n' "$3" "${{4#s3://B/}}" "$6" "$8" >> "{tmp_path}/uploads"; fi
if [ "$1" = "s3api" ]; then echo "An error occurred (404) when calling the HeadObject operation" >&2; exit 254; fi
exit 0
""")
    for f in b.iterdir():
        f.chmod(0o755)
    return {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "BUCKET_NAME": "B"}


def _step(name, cwd, env, replace=()):
    script = _run_block(name)
    for old, new in replace:
        script = script.replace(old, new)
    return subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=cwd, env=env,
                          capture_output=True, text=True, check=False)


def _gate(infra, env):
    """The deploy's redaction gate, with the scanner replaced by echo: prints what it would scan."""
    stub = infra.parent / "py"
    stub.write_text(f'#!/bin/sh\ncase "$1" in *check-published-redaction.py) shift; echo "$@";; '
                    f'*) exec {sys.executable} "$@";; esac\n')
    stub.chmod(0o755)
    return subprocess.run(["bash", str(REPO / "scripts" / "system" / "run-gates.sh"), "redaction"], cwd=infra,
                          env={**env, "PYTHON": str(stub)}, capture_output=True, text=True, check=False)


def _rows(text):
    return [line.split("\t") for line in text.splitlines() if line]


# --- the list ------------------------------------------------------------------

def test_the_deploy_uploads_every_listed_object_with_its_type(tmp_path):
    infra = _build(tmp_path)
    env = _bin(tmp_path)
    out = _step(UPLOAD, infra, env)
    assert out.returncode == 0, out.stderr
    uploaded = _rows((tmp_path / "uploads").read_text())
    keys = {r[1] for r in uploaded}
    assert len(uploaded) == len(keys) == 79
    assert {".well-known/ksi-signal.json", ".well-known/ksi-signal.schema.json", ".well-known/vdr-history.json",
            ".well-known/trust-center.bundle", ".well-known/certification-package-overview.md",
            ".well-known/trust-center-history.json", ".well-known/trust-center-history.bundle"} <= keys
    by_key = {r[1]: r for r in uploaded}
    assert by_key[".well-known/ksi-signal.schema.json"][2:] == ["application/schema+json", "public, max-age=3600"]
    assert by_key[".well-known/vdr-report.md"][2] == "text/markdown; charset=utf-8"
    assert by_key[".well-known/opa-policy-bundle.tar.gz"][2] == "application/gzip"
    assert by_key[".well-known/llms.txt"][2] == "text/plain; charset=utf-8" and ".well-known/llms.bundle" in keys
    # The nightly's beacon and the runtime Lambda's signal are not the deploy's to publish.
    assert not keys & {".well-known/vdr-status.json", ".well-known/ksi-signal-runtime.json"}
    # The attestations are package files: uploaded with the rest.
    assert sum(k.endswith(".intoto.jsonl") for k in keys) == 3


def test_the_gate_scans_exactly_the_text_the_deploy_uploads(tmp_path):
    infra = _build(tmp_path)
    env = _bin(tmp_path)
    assert _step(UPLOAD, infra, env).returncode == 0
    text = {r[0] for r in _rows((tmp_path / "uploads").read_text())
            if not r[0].endswith((".bundle", ".tar.gz", ".intoto.jsonl"))}
    gate = _gate(infra, env)
    assert gate.returncode == 0, gate.stderr
    assert set(gate.stdout.split()) == text and len(text) == 45
    # Never a directory scan: the deploy downloads live files it does not publish.
    script = (REPO / "scripts" / "system" / "run-gates.sh").read_text()
    assert "--root" not in script[script.index("  redaction)"):]


def test_an_absent_corroboration_is_neither_scanned_nor_uploaded(tmp_path):
    infra = _build(tmp_path, skip={"boundary-corroboration.json", "boundary-corroboration.bundle"})
    env = _bin(tmp_path)
    assert _step(UPLOAD, infra, env).returncode == 0
    keys = {r[1] for r in _rows((tmp_path / "uploads").read_text())}
    assert len(keys) == 77 and not any("corroboration" in k for k in keys)
    gate = _gate(infra, env)
    assert "boundary-corroboration.json" not in gate.stdout.split()


@pytest.mark.parametrize("absent", ["trust-center.json", "boundary-map.bundle", "vdr-report.md",
                                    "schemas/ksi-signal.schema.json"])
def test_a_listed_file_the_build_did_not_make_stops_the_upload(tmp_path, absent):
    infra = _build(tmp_path, skip={absent})
    env = _bin(tmp_path)
    out = _step(UPLOAD, infra, env)
    assert out.returncode != 0 and absent in out.stderr
    assert not (tmp_path / "uploads").exists(), "nothing is uploaded when the list is incomplete"
    gate = _gate(infra, env)
    # The gate scans text only, so a missing signature is the upload's to catch.
    assert (gate.returncode != 0) is (not absent.endswith(".bundle"))


def test_the_round_trip_compares_every_uploaded_object_and_attestation(tmp_path):
    infra = _build(tmp_path)
    for a in ("ksi-signal.json", "security-decision-record.json", "vdr-report.json"):
        (infra / f"{a}.intoto.jsonl").write_text("{}")
    env = _bin(tmp_path)
    served = tmp_path / "served" / ".well-known"
    served.mkdir(parents=True)
    rows = _rows(subprocess.run([sys.executable, str(REPO / "scripts" / "trust" / "published-set.py"), "served", "--by", "deploy"],
                                cwd=infra, capture_output=True, text=True, check=True).stdout)
    assert len(rows) == 79
    for f, key in rows:
        (tmp_path / "served" / key).write_bytes((infra / f).read_bytes())
    ok = _step(ROUND_TRIP, infra, env)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert sum(line.startswith("ok: ") for line in ok.stdout.splitlines()) == 79
    # A served Markdown rendering that differs from the build is caught.
    (served / "vdr-report.md").write_text("stale")
    bad = _step(ROUND_TRIP, infra, env)
    assert bad.returncode != 0 and "vdr-report.md" in bad.stdout


def test_attestations_the_deploy_makes_are_the_ones_listed():
    attested = set(re.findall(r"^\s*attest (\S+)\s+scripts/", deploy_workflows.PACKAGE.read_text(), re.M))
    listed = {a["path"].rsplit("/", 1)[-1].removesuffix(".intoto.jsonl")
              for a in freshness_registers.merged()["artifacts"]
              if a["path"].endswith(".intoto.jsonl") and "deploy" in a["published_by"]}
    assert attested == listed and len(listed) == 3


# --- the refresh: only what it rebuilt ---------------------------------------------

REPORTS = {"vdr-report.json", "vdr-report.json.intoto.jsonl", "vdr-trend.json", "vdr-detail-report.json",
           "vdr-accepted-vulnerabilities.json", "vdr-history.json", "vdr-monthly.json"}


def _refresh(tmp_path, served_signal="sig-1", drop=()):
    """The refresh's own upload step over a full build directory less `drop`, with the served manifest's signal."""
    infra = _build(tmp_path, skip=drop)
    m = json.loads((infra / "package-manifest.json").read_text())
    (infra / "package-manifest.json").write_text(json.dumps({**m, "signal_id": "sig-1"}))
    b = tmp_path / "bin"
    b.mkdir()
    (b / "curl").write_text(f"#!/bin/bash\necho '{{\"signal_id\": \"{served_signal}\"}}'\n")
    (b / "aws").write_text(f'#!/bin/bash\nif [ "$2" = put-object ]; then echo "$6" >> "{tmp_path}/uploads"; else echo "$@" >> "{tmp_path}/cdn"; fi\n')
    for f in b.iterdir():
        f.chmod(0o755)
    script = next(s["run"] for s in deploy_workflows.refresh_steps(WORKFLOW) if s["name"] == "Publish the refreshed files")
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "BUCKET_NAME": "B", "DISTRIBUTION_ID": "D", "SITE_ORIGIN": "https://x"}
    r = subprocess.run(["bash", "-c", script], cwd=infra, env=env, capture_output=True, text=True, check=False)
    up = tmp_path / "uploads"
    return r, {k.removeprefix(".well-known/") for k in up.read_text().split()} if up.exists() else set()


def test_the_refresh_uploads_only_what_its_role_may_write(tmp_path):
    r, up = _refresh(tmp_path)
    assert r.returncode == 0, r.stderr
    assert REPORTS | {"ksi-metrics.json", "ksi-metrics.bundle", "package-manifest.json", "package-manifest.bundle",
                      "vdr-report.md", "vdr-report.bundle"} <= up
    tf = (REPO / "infrastructure" / "bootstrap" / "evidence-nightly.tf").read_text()
    grants = re.findall(r'/\.well-known/([\w.*-]+)"', tf)
    assert len(grants) == 4
    for key in up:
        assert any(key.startswith(g[:-1]) if g.endswith("*") else key == g for g in grants), key


def test_after_a_failed_check_the_refresh_uploads_the_metrics_and_the_manifest_alone(tmp_path):
    r, up = _refresh(tmp_path, drop=REPORTS)
    assert r.returncode == 0, r.stderr
    assert up == {"ksi-metrics.json", "ksi-metrics.bundle", "package-manifest.json", "package-manifest.bundle"}


@pytest.mark.parametrize("why, kw", [("a report without its signature", {"drop": {"vdr-history.bundle"}}),
                                     ("a deploy published meanwhile", {"served_signal": "sig-2"})])
def test_the_refresh_uploads_nothing_when(tmp_path, why, kw):
    r, up = _refresh(tmp_path, **kw)
    assert r.returncode != 0 and not up, why


# --- the config fields -----------------------------------------------------------

@pytest.mark.parametrize("field, value", [
    ("published_by", []), ("published_by", ["someone"]), ("published_by", ["deploy", "deploy"]),
    ("markdown", "yes"), ("json_schema", "../ksi.schema.json"), ("optional", 1),
])
def test_a_bad_publish_field_fails_closed(tmp_path, field, value):
    cfg = freshness_registers.raw("trust")
    cfg["artifacts"][0][field] = value
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit):
        _freshness.load_freshness_config(p, layers=("trust",))


def test_every_artifact_names_who_publishes_it(tmp_path):
    cfg = freshness_registers.raw("trust")
    del cfg["artifacts"][0]["published_by"]
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit, match="published_by"):
        _freshness.load_freshness_config(p, layers=("trust",))


def test_the_fedramp_reports_include_the_trust_centers_own(tmp_path):
    """The FedRAMP ID gate gets its list here, so a report of any layer is checked."""
    infra = _build(tmp_path)
    out = subprocess.run([sys.executable, str(REPO / "scripts" / "trust" / "published-set.py"), "reports", "--by", "deploy"],
                         cwd=infra, capture_output=True, text=True, check=True).stdout.split()
    assert {"trust-center.json", "vdr-report.json", "certification-package-overview.json"} <= set(out)
    listed = {a["path"].rsplit("/", 1)[-1] for a in freshness_registers.merged()["artifacts"]
              if a.get("certification_data") and "deploy" in a["published_by"]}
    assert set(out) == listed
