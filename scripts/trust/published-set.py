#!/usr/bin/env python3
"""The files one publisher puts under /.well-known/, from the governed registers.

The freshness registers list every published artifact: the trust layer's own
(infrastructure/schemas/freshness-trust.json), and the system's and package's,
which the package manifest carries. Their `published_by` says which workflow uploads each one, `signature`,
`markdown` and `json_schema` name the files published beside it, and
`optional` marks the one artifact a run may not produce (the operator-run
corroboration). This script turns that list into what a workflow acts on, so
the redaction gate, the upload and the round-trip check cannot drift apart:

    published-set.py scan   --by deploy   # files the redaction gate scans
    published-set.py upload --by deploy   # file, key, content type, cache control
    published-set.py served --by deploy   # file, key: every object to compare after upload
    published-set.py reports --by deploy  # the FedRAMP reports, which carry the FedRAMP ID
    published-set.py listed               # every listed artifact's object name
    published-set.py signed               # artifact, signature, kind, signers, required|optional

With --present, an artifact this run did not build is left out instead of failing it: the unattended refresh publishes
only the KSI metrics when a check failed. Its companions stay required, and the schemas stay the deploy's to publish.

Columns are tab-separated. `scan` leaves out signatures, attestations and
the compiled policy archive, which are not our text (see
check-published-redaction.py).

`signed` is for a verifier rather than a publisher: every artifact a workflow
signs, with its Sigstore bundle (kind `bundle`) or in-toto attestation (kind
`dsse`), and the signers (data/package/signers.json) whose identity may be on it:
the layer that owns it, the nightly when it refreshes it. An artifact both
publish carries whichever signed it last. The runtime signal is left out: the runtime Lambda signs it with a KMS
key, which is checked separately.

Paths are relative to --root (default: the working directory), where the
workflow built the artifacts. A required file that is absent fails the run
(exit 1) and names every missing file; an absent optional artifact is left out
along with its companions. Stdlib only, fail-closed.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _freshness  # noqa: E402
import _signers  # noqa: E402

ATTESTATION = ".intoto.jsonl"
NOT_SCANNED = (".bundle", ".tar.gz", ATTESTATION)
SHORT_CACHE = "public, max-age=300"
SCHEMA_CACHE = "public, max-age=3600"


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
SIGNER_REGISTER = REPO_ROOT / "data" / "package" / "signers.json"
TRUST_REGISTER = REPO_ROOT / "infrastructure" / "schemas" / "freshness-trust.json"
# Every other layer's windows, as the signed package manifest carries them.
MANIFEST = "package-manifest.json"


def content_type(name):
    if name.endswith(".schema.json"):
        return "application/schema+json"
    if name.endswith((".json", ".bundle", ATTESTATION)):
        return "application/json"
    if name.endswith(".md"):
        return "text/markdown; charset=utf-8"
    if name.endswith(".txt"):
        return "text/plain; charset=utf-8"
    if name.endswith(".atom"):
        return "application/atom+xml; charset=utf-8"
    if name.endswith(".csv"):
        return "text/csv"
    if name.endswith(".tar.gz"):
        return "application/gzip"
    raise SystemExit(f"::error::published-set: no content type for {name} (fail-closed)")


def objects(cfg, by):
    """[(artifact, local_file, key)] in config order, for every file `by` publishes."""
    out = []
    for a in cfg["artifacts"]:
        if by not in a["published_by"]:
            continue
        name = a["path"].rsplit("/", 1)[-1]
        files = [(name, a["path"])]
        if "signature" in a:
            files.append((a["signature"].rsplit("/", 1)[-1], a["signature"]))
        if a.get("markdown"):
            md = name.removesuffix(".json") + ".md"
            files.append((md, f".well-known/{md}"))
        if "json_schema" in a:
            files.append((a["json_schema"], ".well-known/" + a["json_schema"].rsplit("/", 1)[-1]))
        out += [(a, f, k) for f, k in files]
    return out


def signed(cfg, doc):
    """[(artifact, signature, kind, signers, optional)] for every workflow-signed artifact."""
    out = []
    for a in cfg["artifacts"]:
        signers = _signers.accepted(doc, a)
        if not a["signed"] or not signers:
            continue
        name = a["path"].rsplit("/", 1)[-1]
        if name.endswith(ATTESTATION):
            out.append((name.removesuffix(ATTESTATION), name, "dsse", signers, bool(a.get("optional"))))
        elif "signature" in a:
            out.append((name, a["signature"].rsplit("/", 1)[-1], "bundle", signers, bool(a.get("optional"))))
        else:
            raise SystemExit(f"::error::published-set: {a['path']} is signed but names no signature (fail-closed)")
    return out


def select(cfg, by, mode, root, present=False):
    rows, missing = [], []
    for a, f, key in objects(cfg, by):
        name = a["path"].rsplit("/", 1)[-1]
        if (present or a.get("optional")) and not (root / name).is_file():
            continue
        if present and f == a.get("json_schema"):
            continue
        if mode == "scan" and f.endswith(NOT_SCANNED):
            continue
        if mode == "reports" and not (a.get("certification_data") and f == name):
            continue
        if not (root / f).is_file():
            missing.append(f)
            continue
        rows.append((f, key))
    if missing:
        raise SystemExit(f"::error::published-set: {by} publishes files that were not built: {missing} (fail-closed)")
    if not rows:
        raise SystemExit(f"::error::published-set: nothing for {by} to {mode} under {root} (fail-closed)")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=("scan", "upload", "served", "reports", "listed", "signed"))
    ap.add_argument("--by", choices=sorted(_freshness.PUBLISHERS))
    ap.add_argument("--root", default=".", help="directory the artifacts were built in")
    ap.add_argument("--manifest", default=None, help="the package manifest, which carries the system and package freshness registers (default: package-manifest.json under --root)")
    ap.add_argument("--present", action="store_true", help="only the artifacts this run built, without their schemas")
    args = ap.parse_args(argv)
    cfg = _freshness.load_freshness_config(args.manifest or Path(args.root) / MANIFEST, TRUST_REGISTER)
    if args.mode == "signed":
        for art, sig, kind, signers, optional in signed(cfg, _signers.load(SIGNER_REGISTER)):
            print(f"{art}\t{sig}\t{kind}\t{','.join(signers)}\t{'optional' if optional else 'required'}")
        return 0
    if args.mode == "listed":
        for a in cfg["artifacts"]:
            print(a["path"].rsplit("/", 1)[-1])
        return 0
    if not args.by:
        ap.error(f"{args.mode} needs --by")
    rows = select(cfg, args.by, args.mode, Path(args.root), args.present)
    for f, key in rows:
        if args.mode in ("scan", "reports"):
            print(f)
        elif args.mode == "upload":
            cache = SCHEMA_CACHE if f.endswith(".schema.json") else SHORT_CACHE
            print(f"{f}\t{key}\t{content_type(f)}\t{cache}")
        else:
            print(f"{f}\t{key}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
