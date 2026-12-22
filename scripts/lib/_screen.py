"""The publication screen: no AWS account ID, and nothing the sensitive-information screen flags.

Two callers run it: the publication gate (scripts/trust/check-published-redaction.py) before an upload to
/.well-known/, and `pack` before one deploy job hands files to the next as a workflow artifact, which anyone signed in
to GitHub can download from a public repository. The caller passes the gitleaks configuration: this library names no
repository path. Stdlib only, fail-closed.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import _redact

# Sigstore's output and compiled archives: not our text.
NOT_SCANNED = (".intoto.jsonl", ".bundle", ".tar.gz")


class ScreenError(Exception):
    """The sensitive-information screen could not run."""


def violations(paths):
    """['<file>: N account ID(s) ...'] for every file that still carries one."""
    found = []
    for p in paths:
        text = p.read_text(encoding="utf-8", errors="replace")
        hits = list(_redact.ACCOUNT_ID.finditer(text))
        if hits:
            where = "; ".join(re.sub(r"[0-9]", "#", text[max(0, m.start() - 30):m.start()]).replace("\n", " ")
                              for m in hits[:3])
            found.append(f"{p.name}: {len(hits)} account ID(s), e.g. after '{where}'")
    return found


def sensitive(paths, config):
    """['<file>: <rule> at line N'] for every gitleaks hit; raises ScreenError if it cannot run."""
    exe = os.environ.get("GITLEAKS") or shutil.which("gitleaks")
    if not exe:
        raise ScreenError("gitleaks not found (set GITLEAKS or put it on PATH)")
    with tempfile.TemporaryDirectory() as scan, tempfile.TemporaryDirectory() as out:
        names = {}
        for i, p in enumerate(paths):
            copy = f"{i:03d}-{p.name}"
            shutil.copyfile(p, Path(scan) / copy)
            names[copy] = p.name
        report = Path(out) / "report.json"
        try:
            run = subprocess.run([exe, "dir", scan, "--config", str(config), "--redact=100", "--no-banner",
                                  "--log-level", "error", "--report-format", "json", "--report-path", str(report),
                                  "--exit-code", "0"], capture_output=True, text=True)
        except OSError as e:
            raise ScreenError(f"gitleaks could not start: {e.strerror}") from e
        if run.returncode != 0 or not report.is_file():
            raise ScreenError(f"gitleaks exited {run.returncode}")
        hits = json.loads(report.read_text() or "[]")
    return [f"{names.get(Path(h['File']).name, Path(h['File']).name)}: {h['RuleID']} at line {h['StartLine']}"
            for h in hits]


def pack(root, out, files, config, optional=(), redact=(), public=()):
    """Copy `files` (paths under `root`) to the same paths under `out`, then screen the copies.

    `optional` files may be absent; any other missing file fails. `redact` files are JSON written with the account ID
    masked. `public` files are third-party public data and are not screened. A copy that fails the screen fails the
    run, before anything is uploaded; `out` is then removed."""
    root, out = Path(root), Path(out)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"::error::pack: {out} already holds files (fail-closed)")
    missing = [f for f in files if f not in optional and not (root / f).is_file()]
    if missing:
        raise SystemExit(f"::error::pack: not built: {missing} (fail-closed)")
    copied = []
    for f in files:
        if not (root / f).is_file():
            continue
        dest = out / f
        dest.parent.mkdir(parents=True, exist_ok=True)
        if f in redact:
            dest.write_text(json.dumps(_redact.redact(json.loads((root / f).read_text())), indent=2) + "\n")
        else:
            shutil.copyfile(root / f, dest)
        if f not in public and not f.endswith(NOT_SCANNED):
            copied.append(dest)
    try:
        bad = violations(copied) or sensitive(copied, config)
    except ScreenError as e:
        shutil.rmtree(out)
        raise SystemExit(f"::error::pack: the sensitive-information screen did not run: {e} (fail-closed)") from e
    if bad:
        shutil.rmtree(out)
        raise SystemExit("::error::pack: the screen found sensitive values; nothing is handed on:\n  " + "\n  ".join(bad))
    return sum(1 for f in out.rglob("*") if f.is_file())
