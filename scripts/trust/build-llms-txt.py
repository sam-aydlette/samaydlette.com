#!/usr/bin/env python3
"""The package's plain-text map for a person or an LLM: /.well-known/llms.txt.

A reader can point any LLM at this one URL and question the signed package
directly. The file says what the system is, what each published artifact is
(its `purpose` in its layer's freshness register, the one
description of it), the FedRAMP schema it declares, its signature, how the
artifacts join, what each status value means (data/trust-center-framing.json,
through trust-center.json) and how to check the signatures.

It describes and never directs. It is written by the provider and read by the
reviewer's tools, so it states facts and gives no instructions to its reader;
tests/trust/test_llms_txt.py fails on wording that tries to. The reviewer's own
instructions come from the reviewer.

Run by the deploy after the trust center is built, in the directory the
artifacts were built in; the deploy then signs and publishes it like every
other artifact. Reads no AWS API. Stdlib only; fails closed on missing input.

    build-llms-txt.py --root infrastructure --site https://example.com \
        --repo owner/name --output infrastructure/llms.txt
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _freshness  # noqa: E402
import _signers  # noqa: E402

ISSUER = _signers.ISSUER
# A declared schema is copied into the map only if it is a URL or a short
# identifier, so no free text from a built artifact can reach the reader.
SCHEMA_ID = re.compile(r"^(https://[\w.-]+/[\w./#-]{0,200}|[\w.:/#-]{1,120})$")
CADENCE = {"deploy": "every deploy", "nightly": "twice a day and after every deploy",
           "runtime": "daily, by the runtime emitter", "operator": "when the operator runs it"}


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTER = _signers.load(REPO_ROOT / "data" / "package" / "signers.json")
SIGNERS = REGISTER["signers"]
# The workflow file each signer's identity names.
WORKFLOW = {name: i.split("/workflows/", 1)[1].split("@", 1)[0] for name, i in SIGNERS.items()}
TRUST_REGISTER = REPO_ROOT / "infrastructure" / "schemas" / "freshness-trust.json"
# Every other layer's windows, as the signed package manifest carries them.
MANIFEST = "package-manifest.json"


def _fail(msg):
    raise SystemExit(f"build-llms-txt: {msg} (fail-closed)")


def _json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        _fail(f"cannot read {path}: {e}")


# Where an artifact names the inventory it was built from or compared against,
# in the order looked for. ksi-signal.json's own signal_id is the inventory, and
# the runtime signal's signal_id is its run's own ID, so neither is looked for.
INVENTORY_FIELDS = ("ksi_signal_id", "providerExtensions.ksiSignalId", "divergence.compared_against.signal_id",
                    "compared_against.ksi_signal_id")


def _built(root, name):
    """A built JSON artifact as a dict, or None."""
    p = Path(root) / name
    if not name.endswith(".json") or not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def inventory_field(root, name):
    """The field through which a built artifact names the inventory, or None."""
    doc = _built(root, name)
    for field in INVENTORY_FIELDS if doc else ():
        node = doc
        for part in field.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, str) and node:
            return field
    return None


def declared_schema(root, name):
    """The schema a built JSON artifact declares (`$schema`, or the SDR's
    `schema`), or None for one that declares none or is not JSON here."""
    doc = _built(root, name)
    s = (doc.get("$schema") or doc.get("schema")) if doc else None
    return s if isinstance(s, str) and SCHEMA_ID.fullmatch(s) else None


def signature_line(a, base, repo):
    name = a["path"].rsplit("/", 1)[-1]
    if not a["signed"]:
        return "not signed"
    if name.endswith(".intoto.jsonl"):
        return "is itself a signed in-toto (DSSE) attestation"
    if "signature" in a:
        who = " or ".join(f"`{WORKFLOW[s]}`" for s in _signers.accepted(REGISTER, a) if s != "retired")
        return f"Sigstore bundle {base}{a['signature'].rsplit('/', 1)[-1]}, signed by {who} on `main` of {repo}"
    return "signed in-band (see the artifact's `provenance` field)"


def build(cfg, tc, root, site, repo):
    base = f"{site.rstrip('/')}/.well-known/"
    system = tc.get("system") or {}
    statuses = (tc.get("framing") or {}).get("statuses") or {}
    if not statuses:
        _fail("trust-center.json carries no status definitions")
    for k in ("generated_at", "commit", "ksi_signal_id"):
        if not tc.get(k):
            _fail(f"trust-center.json has no {k}")
    deploy_id = f"https://github.com/{repo}/.github/workflows/{WORKFLOW['package']}@refs/heads/main"

    out = [
        f"# {site.split('://', 1)[-1].rstrip('/')}: FedRAMP 20x Class C proof-of-concept package",
        "",
        "> Signed, machine-readable compliance artifacts for one system, published on every deploy from one "
        "canonical inventory. The system is a proof of concept of continuous compliance as policy as code. "
        "It is not FedRAMP authorized, has no agency sponsor and holds no federal data.",
        "",
        f"System: `{system.get('id', 'unknown')}`. Impact level: {system.get('impact_level', 'unknown')} "
        "(FIPS-199), FedRAMP 20x Class C.",
        f"This file was built from commit `{tc['commit']}` at {tc['generated_at']}, "
        f"from the inventory with signal_id `{tc['ksi_signal_id']}`.",
        "",
        "## How the artifacts fit together",
        "",
        f"- Every artifact below is served from {base}. Each is JSON unless its name says otherwise; "
        "a `.md` file beside a JSON artifact is its human-readable rendering.",
        "- `ksi-signal.json` is the canonical inventory, identified by its `signal_id`. An artifact that names the "
        "inventory it was built from says which field holds it in its entry below; the same value means the same "
        "build. An entry that names no field carries no inventory ID.",
        "- A finding in `vdr-report.json` names `component_id`, which is a `component_id` in `ksi-signal.json` "
        "`components` and an `id` in `boundary-map.json` `nodes`. Its `decision_id` (DEC-NNN) is an `id` in "
        "`trust-center.json` `decision_log`.",
        "- The reports in FedRAMP's schemas carry `certificationPackageOverviewUri`, the link to the "
        "Certification Package Overview.",
        "- Each artifact has a freshness window: the oldest it may be before it counts as stale. Its entry below "
        "names the timestamp its age is measured from. `trust-center.json` `freshness_config` holds every window.",
        "- `trust-center.json` `decisions_pending` lists what waits on a person's decision, and `live_queue` the "
        "dated items coming due.",
        "",
        "## Status values",
        "",
        "Rules and KSIs in `security-decision-record.json` carry one of these statuses. Only Implemented counts as met.",
        "",
        *[f"- **{k}**: {v}" for k, v in statuses.items()],
        "",
        "## Artifacts",
        "",
    ]
    for a in cfg["artifacts"]:
        name = a["path"].rsplit("/", 1)[-1]
        if name == "llms.txt":
            continue
        parts = [f"- [{name}]({base}{name}): {a['purpose']}"]
        schema = declared_schema(root, name)
        if schema:
            parts.append(f"Declares schema `{schema}`.")
        field = inventory_field(root, name)
        if field:
            parts.append(f"Names the inventory in `{field}`.")
        ts = a["timestamp"]
        since = f"`{ts['field']}`" if ts["source"] == "json" else "the HTTP Last-Modified header"
        parts.append(f"Rebuilt {CADENCE[a['cadence']]}; freshness window {a['max_age_hours']:g} hours, "
                     f"measured from {since}.")
        parts.append(f"Signature: {signature_line(a, base, repo)}.")
        if a.get("optional"):
            parts.append("Published only when the operator has run it.")
        out.append(" ".join(parts))
    out += [
        "",
        "## Checking a signature",
        "",
        "A Sigstore bundle verifies with cosign. For an artifact the deploy signs:",
        "",
        "```",
        "cosign verify-blob trust-center.json --bundle trust-center.bundle \\",
        f"  --certificate-oidc-issuer {ISSUER} \\",
        f"  --certificate-identity {deploy_id}",
        "```",
        "",
        "An artifact another workflow signs names that workflow, which its entry gives, in the identity instead. "
        f"`scripts/trust/verify-published.sh` in https://github.com/{repo} checks every artifact, its signer "
        "and that all of them bind to one inventory.",
        "",
        "## More",
        "",
        f"- [Trust Center]({site.rstrip('/')}/trust/): the human view of this package.",
        f"- [Source](https://github.com/{repo}): the generators, gates and policies that build it.",
        "",
    ]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=".", help="the directory the artifacts were built in")
    ap.add_argument("--site", required=True, help="the site's origin, e.g. https://example.com")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name of the source repository")
    ap.add_argument("--manifest", default=None, help="the package manifest, which carries the system and package freshness registers (default: package-manifest.json under --root)")
    ap.add_argument("--output", default="llms.txt")
    a = ap.parse_args(argv)
    if not a.repo or a.repo.count("/") != 1:
        _fail("--repo must be owner/name")
    if not a.site.startswith("https://"):
        _fail("--site must be an https:// origin")
    cfg = _freshness.load_freshness_config(a.manifest or Path(a.root) / MANIFEST, TRUST_REGISTER)
    tc = _json(Path(a.root) / "trust-center.json")
    text = build(cfg, tc, a.root, a.site, a.repo)
    Path(a.output).write_text(text, encoding="utf-8")
    print(f"build-llms-txt: {sum(1 for x in cfg['artifacts'] if not x['path'].endswith('llms.txt'))} artifact(s) described")
    return 0


if __name__ == "__main__":
    sys.exit(main())
