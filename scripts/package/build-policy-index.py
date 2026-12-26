#!/usr/bin/env python3
# =============================================================================
# POLICY INDEX BUILDER  (CR26 CDS-CSO-IRP)
# =============================================================================
# CR26 CDS-CSO-IRP requires a machine-readable reference to every relevant policy
# and procedure, with seven fields each: name; file/page name; brief summary;
# word count; current version; date of last update; related FedRAMP Practices.
# This scans the repo's policy and procedure markdown and emits that index as
# JSON + human-readable markdown. Every markdown file it scans is indexed unless
# NOT_POLICIES says why not, so a new document cannot be left out silently, and
# a missing or blank field stops the build. Each entry's last-update date and version are the last commit that changed
# it; the build refuses a shallow clone, where every file looks changed today.
#
#   build-policy-index.py            # run from repo root
# =============================================================================

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from _common import fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]

# Family/topic -> related FedRAMP Practices, keyed by filename stem.
RELATED = {
    "secure-configuration-guide": "SCG-CSO-*, SCG-ENH-*",
    "cm-policy": "CM family; SCN-*, MAS-*, KSI-CMT",
    "ir-policy": "IR family; IEC-CSO-*, VER-TFR-IRI, KSI-INR",
    "ra-policy": "RA family; VDR-*, VER-*, KSI-MLA",
    "sc-policy": "SC family; CMU-CSO-*, KSI-SVC",
    "sr-policy": "SR family; KSI-SCR",
    "continuous-monitoring-plan": "CCM-OCR-*, CCM-QTR-*",
    "incident-response": "IR family; IEC-CSO-*",
    "recovery-plan": "CP family; KSI-RPL",
    "security-review": "CA family; KSI-PIY",
    "supply-chain": "SR family; KSI-SCR",
    "privacy-threshold-analysis": "PT family",
    "rules-of-behavior": "PL-4, PS family",
    "resource-tagging-standard": "CM-8, KSI-PIY-GIV, VER-EVA-EIR",
    "silk-reeling-deploy": "CM family; KSI-CMT",
    "verification": "KSI-SCR; CDS-CSO-*",
    "evidence-sla-alarm": "KSI-MLA, KSI-INR",
    "operator-elevation": "AC family; KSI-IAM-ELP, KSI-IAM-JIT",
    "vuln-gate-failure": "RA-5; VDR-TFR-*, VER-*",
    "scn/README": "CM family; SCN-*",
    "bootstrap/README": "CM family; KSI-CMT, KSI-IAM",
}

# Where policies and procedures live. Every match is indexed unless NOT_POLICIES
# names it.
SCANNED = ("docs/**/*.md", "infrastructure/bootstrap/*.md")
NOT_POLICIES = {
    "docs/policies/README.md": "the contents page of the policies, each indexed itself",
    "docs/architecture-decisions.md": "a record of decisions",
    "docs/architecture/*.md": "explanations of design choices, not policies",
    "docs/cr26-applicability.md": "a determination of which rule families apply",
    "docs/ksi-signal.md": "a data format reference",
    "docs/training-log.md": "a record of training completed",
    "docs/scn/SCN-*.md": "records of single changes, published as notifications",
    "docs/scn/pre-analysis-review-*.md": "a record of one review",
}
FIELDS = ("name", "file", "summary", "word_count", "version", "last_updated", "related_practices")


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"


def _is_shallow():
    out = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                         cwd=REPO, capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        sys.exit(f"build-policy-index: not a git checkout ({out.stderr.strip()}); refusing to guess dates")
    return out.stdout.strip() == "true"


def _last_change(path):
    """(date, commit) of the last commit that changed `path`. Fails closed: a
    date this index cannot read is never published as a guess or a blank. In a
    shallow clone every file looks last changed by the one commit fetched, which
    published the deploy date as every policy's date; main() refuses that."""
    out = subprocess.run(["git", "log", "-1", "--format=%cs %H", "--", str(path)],
                         cwd=REPO, capture_output=True, text=True, timeout=10)
    parts = out.stdout.split()
    if out.returncode != 0 or len(parts) != 2:
        sys.exit(f"build-policy-index: no git history for {path}")
    return parts[0], parts[1]


def _summary(text):
    """The first paragraph, cut at 240 characters."""
    para = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "---", ">")):
            if para:
                break
            continue
        para.append(re.sub(r"[*`_\[\]]", "", s))
    return " ".join(para)[:240]


def _name(text, stem):
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return stem.replace("-", " ").title()


def files_to_index(repo=None):
    repo = Path(repo or REPO)
    found = {p.relative_to(repo) for pattern in SCANNED for p in repo.glob(pattern)}
    return sorted(str(p) for p in found if not any(p.match(skip) for skip in NOT_POLICIES))


def check_entries(entries):
    """CDS-CSO-IRP: every entry carries all seven fields, none blank."""
    if not entries:
        sys.exit("build-policy-index: no policies or procedures found (CDS-CSO-IRP)")
    for e in entries:
        blank = [f for f in FIELDS if not str(e.get(f) or "").strip()]
        if blank:
            sys.exit(f"build-policy-index: {e.get('file')}: missing {', '.join(blank)} (CDS-CSO-IRP). "
                     "Add related practices in RELATED, or say in NOT_POLICIES why it is not a policy or procedure")


def index_file(rel):
    path = REPO / rel
    text = path.read_text()
    stem = path.stem
    words = len(re.findall(r"\S+", text))
    date, commit = _last_change(path)
    related = RELATED.get(f"{path.parent.name}/README" if stem == "README" else stem) or (
        f"{stem.split('-')[0].upper()} family" if stem.endswith("-policy") else "")
    return {
        "name": _name(text, stem),
        "file": rel,
        "summary": _summary(text),
        "word_count": words,
        "version": f"git:{commit[:12]}",
        "last_updated": date,
        "related_practices": related,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default="policy-index.json")
    ap.add_argument("--md-output", default="policy-index.md")
    a = ap.parse_args()

    if _is_shallow():
        sys.exit("build-policy-index: shallow clone; the last-update dates need full history "
                 "(actions/checkout fetch-depth: 0)")
    entries = [index_file(f) for f in files_to_index()]
    check_entries(entries)
    index = {
        "index_type": "policy-and-procedure-index",
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),  # CDS-CSO-FID
        "rule": "CDS-CSO-IRP",
        "count": len(entries),
        "entries": entries,
    }
    Path(a.output).write_text(json.dumps(index, indent=2) + "\n")
    if a.md_output:
        out = ["# Policy and Procedure Index", "",
               f"Machine- and human-readable index of {len(entries)} policies and procedures "
               "(CDS-CSO-IRP). Source of truth: the JSON alongside this file.", "",
               "| Policy | File | Summary | Words | Version | Last updated | Related Practices |",
               "|---|---|---|---|---|---|---|"]
        for e in entries:
            cells = [e["name"], f"`{e['file']}`", e["summary"], e["word_count"], f"`{e['version']}`",
                     e["last_updated"], e["related_practices"]]
            out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |")
        Path(a.md_output).write_text("\n".join(out) + "\n")
    print(f"policy-index: {len(entries)} policies indexed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
