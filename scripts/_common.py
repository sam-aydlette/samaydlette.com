#!/usr/bin/env python3
# =============================================================================
# SHARED GENERATOR HELPERS
# =============================================================================
# The one place the artifact generators share code.
#
# Every generator here is deliberately standalone-runnable and stdlib-only: CI
# invokes them as plain scripts from varying working directories (the KSI signal
# builder runs as `python3 ../scripts/build-ksi-signal.py` from infrastructure/),
# and there is no package, no install step, and no PYTHONPATH to depend on. That
# constraint is worth keeping, so this module is imported the same way
# tools/essay/paths.py already is:
#
#     import os, sys
#     sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
#     from _common import sha256_file
#
# The insert is __file__-relative, so it resolves from any cwd.
#
# WHAT BELONGS HERE: only definitions that were already duplicated VERBATIM, and
# only where divergence between the copies would be a bug rather than a choice.
#
# WHAT DOES NOT BELONG HERE: same-named functions that do different things.
# render_markdown() exists several times and renders a different artifact each
# time. Merging those would be a behavior change wearing the costume of a
# cleanup.
# =============================================================================

import hashlib
import json
import os
import subprocess
import uuid
from pathlib import Path

# =============================================================================
# hashing
# =============================================================================
def sha256_file(path):
    """Streamed sha256 of a file, as hex.

    Chunked rather than read-all because the artifacts this hashes include the
    Lambda deployment zips.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sid(ns, *parts):
    """Deterministic UUIDv5 from a namespace and path segments.

    The namespace is an argument rather than a module constant on purpose: each
    generator owns its own NS, and those values are load-bearing — they decide
    the UUIDs in committed OSCAL documents. Sharing one namespace here would
    silently renumber every artifact that adopted it.
    """
    return str(uuid.uuid5(ns, ":".join(parts)))


# =============================================================================
# package metadata: version and source (CPO-CSO-MTD, SDR-CSO-MTD)
# =============================================================================
def commit():
    """The commit the package is built from: GITHUB_SHA in CI, else the checkout's HEAD."""
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True, cwd=Path(__file__).resolve().parent).stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        return None


def run_url():
    """The GitHub Actions run that built the package, or None outside CI."""
    e = os.environ
    if all(e.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID")):
        return f"{e['GITHUB_SERVER_URL']}/{e['GITHUB_REPOSITORY']}/actions/runs/{e['GITHUB_RUN_ID']}"
    return None


# =============================================================================
# the FedRAMP ID (CDS-CSO-FID)
# =============================================================================
OFFERING = Path(__file__).resolve().parent.parent / "data" / "cds" / "offering.json"


def fedramp_id(path=OFFERING):
    """The offering's FedRAMP ID, which every FedRAMP report carries. One source:
    data/cds/offering.json, where the operator's decision to use a placeholder is
    recorded beside it (fedramp_id_decision: decision, by, on). Fail-closed: no
    report is written without the ID or without that decision."""
    try:
        off = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"::error::no FedRAMP ID: {path} unreadable ({e}) (CDS-CSO-FID, fail-closed)") from e
    fid = off.get("fedramp_id")
    if not isinstance(fid, str) or not fid.strip():
        raise SystemExit(f"::error::no FedRAMP ID in {path} (CDS-CSO-FID, fail-closed)")
    dec = off.get("fedramp_id_decision")
    if not isinstance(dec, dict) or not all(isinstance(dec.get(k), str) and dec[k].strip()
                                            for k in ("decision", "by", "on")):
        raise SystemExit(f"::error::{path}: the FedRAMP ID has no recorded decision "
                         "(fedramp_id_decision: decision, by, on) (CDS-CSO-FID, fail-closed)")
    return fid
