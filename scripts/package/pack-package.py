#!/usr/bin/env python3
"""The package as one artifact: what the signed manifest lists, and the trust layer's inputs (SCN-2026-078).

    pack-package.py OUT        (from infrastructure/, after the package is built, gated and signed)

The file list comes from the package manifest: every artifact with its signature and Markdown rendering, the manifest
itself, and an issued quarterly report when this run froze or re-signed one. Beside it go the files a trust center reads
but nobody publishes: the reconciliation hand-off, the decision log, the inputs from the system registers, and the
trust-root and hand-applied-settings checks. The policy bundle the system signed travels with them. The copies pass the publication screen (scripts/lib/_screen.py), because
anyone signed in to GitHub can download the artifact.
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


def package_files(manifest, root):
    """The files under infrastructure/ that make up the package the manifest describes."""
    names = ["package-manifest.json", "package-manifest.bundle"]
    for a in manifest["artifacts"]:
        name = a["path"].split("/", 1)[1]
        names.append(name)
        if a.get("signature"):
            names.append(a["signature"].split("/", 1)[1])
        if name.endswith(".json") and (root / (name[:-len(".json")] + ".md")).is_file():
            names.append(name[:-len(".json")] + ".md")
    for d in ("ocr", "ocr-resigned"):
        names += sorted(str(p.relative_to(root)) for p in (root / d).rglob("*") if p.is_file())
    return [f"infrastructure/{n}" for n in dict.fromkeys(names)]


def main(argv):
    if len(argv) != 1:
        print("usage: pack-package.py OUT", file=sys.stderr)
        return 2
    infra = REPO / "infrastructure"
    manifest = json.loads((infra / "package-manifest.json").read_text())
    n = _screen.pack(REPO, argv[0], tuple(package_files(manifest, infra)) + INPUTS, SCREEN)
    print(f"package: {n} files, screened")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
