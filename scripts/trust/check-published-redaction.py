#!/usr/bin/env python3
"""Publication gate: no published artifact carries an AWS account ID or other sensitive information.

Run immediately before a workflow uploads to /.well-known/, over the directory
the artifacts were built in:

    python3 ../scripts/trust/check-published-redaction.py ksi-signal.json ...  # the workflows
    python3 ../scripts/trust/check-published-redaction.py --root DIR  # a fetched copy

The workflows name exactly the files their upload step publishes, because their
working directories also hold live files they downloaded as inputs and do not
publish (the deploy reads the runtime signal, which the runtime Lambda
publishes). tests/trust/test_published_redaction.py holds each list equal to its
upload step. With no file arguments it scans every artifact the governed freshness config lists (the set of files
this site publishes; tests/trust/test_freshness_config.py fails if a workflow
publishes one that is not listed) that is present under --root, together with
its Markdown rendering. Signatures and provenance envelopes are Sigstore's
output, not ours, and the policy bundle is a compiled archive, so those are not
scanned. A file that is listed but absent is skipped: each workflow publishes
only its own subset, and the round-trip and freshness checks cover absence.

Any standalone twelve-digit number fails the run (exit 1). The number itself is
never printed: the message names the file, the count, and the text before each
match with digits masked. No file to scan at all is a misconfiguration and also
fails (exit 2), so a wrong --root cannot pass silently.

The redaction it enforces is applied by scripts/lib/_redact.py in the inventory
builder; everything else published derives from that inventory.

Then the same files go through gitleaks with the governed screen in
infrastructure/schemas/gitleaks.toml (CDS-CSO-RIS, CCM-OCR-LSI): credentials,
IP addresses and CIDR blocks, and email addresses outside the allowed domains.
Any hit fails the run (exit 1), naming the file, the rule and the line, never
the value (--redact=100). gitleaks missing or erroring fails it too (exit 2):
a screen that did not run has not passed. The binary is GITLEAKS, else
`gitleaks` on PATH, pinned with its SHA-256 in the workflows.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _freshness  # noqa: E402
import _redact  # noqa: E402

NOT_SCANNED = (".intoto.jsonl", ".bundle", ".tar.gz")
GITLEAKS_CONFIG = Path(__file__).resolve().parents[2] / "infrastructure" / "schemas" / "gitleaks.toml"


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
TRUST_REGISTER = REPO_ROOT / "infrastructure" / "schemas" / "freshness-trust.json"
# Every other layer's windows, as the signed package manifest carries them.
MANIFEST = "package-manifest.json"


class ScreenError(Exception):
    """The sensitive-information screen could not run."""


def candidates(cfg, root):
    """The files under root to scan, in config order."""
    out = []
    for a in cfg["artifacts"]:
        name = Path(a["path"]).name
        if name.endswith(NOT_SCANNED):
            continue
        for n in (name, f"{Path(name).stem}.md" if name.endswith(".json") else None):
            if n and (root / n).is_file() and (root / n) not in out:
                out.append(root / n)
    return out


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


def sensitive(paths, config=GITLEAKS_CONFIG):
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


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=".", help="directory the artifacts were built in")
    ap.add_argument("--manifest", default=None, help="the package manifest, which carries the system and package freshness registers (default: package-manifest.json under --root)")
    ap.add_argument("files", nargs="*", help="scan exactly these files instead (each must exist)")
    args = ap.parse_args(argv)

    if args.files:
        paths = [Path(f) for f in args.files]
        missing = [str(p) for p in paths if not p.is_file()]
        if missing:
            print(f"::error::publication redaction gate: not found: {missing}", file=sys.stderr)
            return 2
    else:
        paths = candidates(_freshness.load_freshness_config(args.manifest or Path(args.root) / MANIFEST, TRUST_REGISTER), Path(args.root))
    if not paths:
        print(f"::error::publication redaction gate: nothing to scan under {args.root}", file=sys.stderr)
        return 2
    bad = violations(paths)
    if bad:
        print(f"::error::publication redaction gate: {len(bad)} artifact(s) carry an AWS account ID; "
              "nothing is published (scripts/lib/_redact.py)", file=sys.stderr)
        for b in bad:
            print(f"  ✗ {b}", file=sys.stderr)
        return 1
    try:
        leaks = sensitive(paths)
    except ScreenError as e:
        print(f"::error::publication redaction gate: the sensitive-information screen did not run: {e}",
              file=sys.stderr)
        return 2
    if leaks:
        print(f"::error::publication redaction gate: {len(leaks)} sensitive value(s) found by the screen "
              "(infrastructure/schemas/gitleaks.toml); nothing is published", file=sys.stderr)
        for b in leaks:
            print(f"  ✗ {b}", file=sys.stderr)
        return 1
    print(f"publication redaction gate OK: {len(paths)} artifact(s) carry no AWS account ID "
          "and nothing the sensitive-information screen flags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
