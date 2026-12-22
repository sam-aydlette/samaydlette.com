#!/usr/bin/env python3
"""The package manifest: one signed index of every package artifact (SCN-2026-070, phase 11a).

A consumer of the package (the Trust Center, a verifier, another trust target) can check the whole package from
this one file: each artifact's path, sha256, size, media type, signature, schema and freshness window. The
manifest is signed like every other artifact, so its hashes bind each file to the build that published it.

The package artifacts are the ones in the package's freshness register (infrastructure/schemas/freshness-package.json).
The register also says which workflow publishes each one:

- the deploy publishes all of them, so every one must be in --dir; a missing one fails the build;
- the nightly republishes the vulnerability reports and the KSI metric history. It names the files it published
  this run (--refreshed), and every other entry is carried forward from the published manifest (--previous),
  which the workflow fetched and verified first. A file the nightly publishes but did not refresh this run is
  carried forward too, so the manifest never names bytes that were not published.

The manifest also carries the system's and the package's freshness registers whole (`freshness`), so the trust
layer reads its own register and this file, and no file of another layer. --registers-only writes just those
registers, for a run that needs the windows before it has a manifest; that file is a hand-off, never published.

Fails closed: an artifact that is neither built here nor in the previous manifest stops the build.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from _common import sha256_file  # noqa: E402
from _freshness import carry, load_freshness_config  # noqa: E402

SCHEMAS = REPO / "infrastructure" / "schemas"
# The registers this layer may read: the system's and its own.
REGISTERS = (SCHEMAS / "freshness-system.json", SCHEMAS / "freshness-package.json")
SCHEMA_VERSION = "1.1.0"
MANIFEST = ".well-known/package-manifest.json"
MEDIA_TYPES = {".json": "application/json", ".jsonl": "application/json", ".atom": "application/atom+xml",
               ".md": "text/markdown; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".gz": "application/gzip"}


def fail(msg):
    raise SystemExit(f"::error::package manifest: {msg} (fail-closed)")


def package_artifacts(cfg):
    """The entries of the package's own register, the manifest itself excluded."""
    return [a for a in cfg["artifacts"] if a["layer"] == "package" and a["path"] != MANIFEST]


def carried_registers(paths=REGISTERS):
    """The system and package freshness registers, whole, for the trust layer to read from the manifest."""
    return [carry(p, p.relative_to(REPO).as_posix() if p.is_relative_to(REPO) else p.name) for p in paths]


def entry(a, path):
    """The manifest entry for register entry `a`, describing the file at `path`."""
    e = {"path": a["path"], "sha256": sha256_file(path), "size": path.stat().st_size,
         "media_type": MEDIA_TYPES.get(Path(a["path"]).suffix, "application/octet-stream"),
         "generator": a["generator"], "cadence": a["cadence"], "max_age_hours": a["max_age_hours"]}
    if a.get("signature"):
        e["signature"] = a["signature"]
    if a.get("json_schema"):
        e["json_schema"] = a["json_schema"]
    if path.suffix == ".json":
        try:
            doc = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            fail(f"{a['path']} is not valid JSON ({exc})")
        version = doc.get("schema_version") if isinstance(doc, dict) else None
        if isinstance(version, str):
            e["schema_version"] = version
    return e


def build(cfg, registers, directory, by, signal_id, commit, refreshed=(), previous=None, now=None):
    directory = Path(directory)
    carried = {e["path"]: e for e in (previous or {}).get("artifacts", [])}
    refreshed = set(refreshed)
    out = []
    for a in package_artifacts(cfg):
        name = a["path"].split("/", 1)[1]
        local = directory / name
        if by == "deploy":
            if not local.is_file():
                if a.get("optional"):
                    continue
                fail(f"{a['path']} was not built by this deploy")
            out.append(entry(a, local))
        elif name in refreshed:
            if "nightly" not in a["published_by"]:
                fail(f"{a['path']} is not published by the nightly")
            if not local.is_file():
                fail(f"{a['path']} is named as refreshed but was not built")
            out.append(entry(a, local))
        elif a["path"] in carried:
            out.append(carried[a["path"]])
        elif not a.get("optional"):
            fail(f"{a['path']} is neither refreshed by this run nor in the published manifest")
    unknown = refreshed - {a["path"].split("/", 1)[1] for a in package_artifacts(cfg)}
    if unknown:
        fail(f"--refreshed names files that are not package artifacts: {sorted(unknown)}")
    return {
        "schema_version": SCHEMA_VERSION,
        "signal_id": signal_id,
        "commit": commit,
        "built_by": by,
        "built_at": (now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat(),
        "freshness_config_sha256": cfg["sha256"],
        "freshness": registers,
        "artifacts": sorted(out, key=lambda e: e["path"]),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", default=".", help="where this run's package artifacts are")
    ap.add_argument("--by", choices=("deploy", "nightly"), help="the workflow that publishes the manifest")
    ap.add_argument("--registers-only", action="store_true", help="write only the freshness registers (a hand-off)")
    ap.add_argument("--ksi-signal", default="ksi-signal.json", help="the inventory the package is built from")
    ap.add_argument("--refreshed", nargs="*", default=[], help="nightly: the package files this run published")
    ap.add_argument("--previous", help="nightly: the published manifest, already verified")
    ap.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    ap.add_argument("--output", default="package-manifest.json")
    a = ap.parse_args()

    cfg = load_freshness_config(*REGISTERS, layers=("system", "package"))
    if a.registers_only:
        out = Path(a.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"freshness": carried_registers()}, indent=2) + "\n")
        print(f"package manifest: the freshness registers only ({cfg['version']}) -> {out}")
        return
    if not a.by:
        ap.error("--by is required unless --registers-only")
    try:
        signal_id = json.loads(Path(a.ksi_signal).read_text())["signal_id"]
    except (OSError, ValueError, KeyError) as exc:
        fail(f"no signal_id in {a.ksi_signal} ({exc})")
    previous = None
    if a.by == "nightly":
        if not a.previous:
            fail("the nightly carries entries forward from the published manifest; pass --previous")
        previous = json.loads(Path(a.previous).read_text())
        if previous.get("signal_id") != signal_id:
            fail(f"the published manifest is for {previous.get('signal_id')}, this run's inventory is {signal_id}")
    elif a.previous or a.refreshed:
        fail("the deploy builds every package artifact; --previous and --refreshed are for the nightly")
    if not a.commit:
        fail("no commit (set GITHUB_SHA or pass --commit)")
    doc = build(cfg, carried_registers(), a.dir, a.by, signal_id, a.commit, a.refreshed, previous)
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    print(f"package manifest: {len(doc['artifacts'])} artifacts for {signal_id} ({a.by})")


if __name__ == "__main__":
    main()
