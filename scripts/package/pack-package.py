#!/usr/bin/env python3
"""The package as one artifact: what the signed manifest lists, and the trust layer's inputs (SCN-2026-078).

    pack-package.py OUT                      (from infrastructure/, after the package is built, gated and signed)
    pack-package.py OUT --refreshed FILE...  (the unattended refresh: only the files it rebuilt)

The file list comes from the package manifest: every artifact with its signature and Markdown rendering, the manifest
itself, and an issued quarterly report when this run froze or re-signed one. Beside it go the files a trust center reads
but nobody publishes: the reconciliation hand-off, the decision log, the inputs from the system registers, and the
trust-root and hand-applied-settings checks. The policy bundle the system signed travels with them. The copies pass the publication screen (scripts/lib/_screen.py), because
anyone signed in to GitHub can download the artifact.

A refresh hands on the manifest and the files it rebuilt. With the vulnerability report it adds what the trust layer's
reconciliation gate reads: the published inventory, decision record and overview the reports were checked against.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _screen  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCREEN = REPO / "scripts" / "lib" / "gitleaks.toml"
INPUTS = ("build/package/reconcile-package.json", "build/package/decision-log.json",
          "build/package/trust-center-inputs.json", "infrastructure/trust-root-plan.json",
          "infrastructure/manual-settings.json",
          # The system's own published files, passed on as it signed them.
          "infrastructure/opa-policy-bundle.tar.gz", "infrastructure/opa-policy-bundle.tar.gz.bundle")


# What the trust layer's reconciliation gate reads beside a refreshed vulnerability report.
GATE_FILES = ("infrastructure/ksi-signal.json", "infrastructure/security-decision-record.json",
              "infrastructure/certification-package-overview.json", "build/package/reconcile-package.json")


def package_files(manifest, root, only=None):
    """The files under infrastructure/ that make up the package the manifest describes, or the ones named in `only`."""
    names = ["package-manifest.json", "package-manifest.bundle"]
    if only is not None:
        unknown = set(only) - {a["path"].split("/", 1)[1] for a in manifest["artifacts"]}
        if unknown:
            raise SystemExit(f"::error::pack-package: not in the manifest: {sorted(unknown)} (fail-closed)")
    for a in manifest["artifacts"]:
        name = a["path"].split("/", 1)[1]
        if only is not None and name not in only:
            continue
        names.append(name)
        if a.get("signature"):
            names.append(a["signature"].split("/", 1)[1])
        if name.endswith(".json") and (root / (name[:-len(".json")] + ".md")).is_file():
            names.append(name[:-len(".json")] + ".md")
    for d in ("ocr", "ocr-resigned") if only is None else ():
        names += sorted(str(p.relative_to(root)) for p in (root / d).rglob("*") if p.is_file())
    return [f"infrastructure/{n}" for n in dict.fromkeys(names)]


def main(argv):
    refreshed = argv[2:] if argv[1:2] == ["--refreshed"] else None
    if not argv or argv[0].startswith("-") or (len(argv) != 1 and not refreshed):
        print("usage: pack-package.py OUT [--refreshed FILE...]", file=sys.stderr)
        return 2
    infra = REPO / "infrastructure"
    manifest = json.loads((infra / "package-manifest.json").read_text())
    extra = INPUTS if refreshed is None else GATE_FILES if "vdr-report.json" in refreshed else ()
    n = _screen.pack(REPO, argv[0], tuple(package_files(manifest, infra, refreshed)) + extra, SCREEN)
    print(f"package: {n} files, screened")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
