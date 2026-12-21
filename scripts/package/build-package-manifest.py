#!/usr/bin/env python3
"""The package manifest: one signed index of every package artifact (SCN-2026-070, phase 11a).

A consumer of the package (the Trust Center, a verifier, another trust target) can check the whole package from
this one file: each artifact's path, sha256, size, media type, signature, schema and freshness window. The
manifest is signed like every other artifact, so its hashes bind each file to the build that published it.

The package artifacts are the ones the freshness register (infrastructure/schemas/freshness-config.json) says a
package-layer script generates (scripts/package/). The register also says which workflow publishes each one:

- the deploy publishes all of them, so every one must be in --dir; a missing one fails the build;
- the nightly republishes the vulnerability reports and the KSI metric history. It names the files it published
  this run (--refreshed), and every other entry is carried forward from the published manifest (--previous),
  which the workflow fetched and verified first. A file the nightly publishes but did not refresh this run is
  carried forward too, so the manifest never names bytes that were not published.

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
from _freshness import load_freshness_config  # noqa: E402

FRESHNESS_CONFIG = REPO / "infrastructure" / "schemas" / "freshness-config.json"
SCHEMA_VERSION = "1.0.0"
MANIFEST = ".well-known/package-manifest.json"
PACKAGE_GENERATORS = "scripts/package/"
MEDIA_TYPES = {".json": "application/json", ".jsonl": "application/json", ".atom": "application/atom+xml",
               ".md": "text/markdown; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".gz": "application/gzip"}


def fail(msg):
    raise SystemExit(f"::error::package manifest: {msg} (fail-closed)")


def package_artifacts(cfg):
    """The register's entries for artifacts a package-layer script generates, the manifest itself excluded."""
    return [a for a in cfg["artifacts"] if a["generator"].startswith(PACKAGE_GENERATORS) and a["path"] != MANIFEST]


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


def build(cfg, cfg_sha256, directory, by, signal_id, commit, refreshed=(), previous=None, now=None):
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
        "freshness_config_sha256": cfg_sha256,
        "artifacts": sorted(out, key=lambda e: e["path"]),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", default=".", help="where this run's package artifacts are")
    ap.add_argument("--by", choices=("deploy", "nightly"), required=True)
    ap.add_argument("--ksi-signal", default="ksi-signal.json", help="the inventory the package is built from")
    ap.add_argument("--refreshed", nargs="*", default=[], help="nightly: the package files this run published")
    ap.add_argument("--previous", help="nightly: the published manifest, already verified")
    ap.add_argument("--config", default=str(FRESHNESS_CONFIG), help="the freshness register")
    ap.add_argument("--commit", default=os.environ.get("GITHUB_SHA"))
    ap.add_argument("--output", default="package-manifest.json")
    a = ap.parse_args()

    cfg = load_freshness_config(a.config)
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
    doc = build(cfg, cfg["sha256"], a.dir, a.by, signal_id, a.commit, a.refreshed, previous)
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    print(f"package manifest: {len(doc['artifacts'])} artifacts for {signal_id} ({a.by})")


if __name__ == "__main__":
    main()
