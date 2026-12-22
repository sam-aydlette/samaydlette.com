#!/usr/bin/env python3
"""The system layer's hand-off to the package build: a fixed list of files, masked and screened (SCN-2026-078).

    pack-handoff.py OUT        (after the system job has collected and gated everything)
    pack-handoff.py --nightly OUT (the unattended refresh: the published inventory and what the checks collected)
    pack-handoff.py --plan OUT (the checks job, for the system job: what the plan was judged to be, never the plan)

Anyone signed in to GitHub can download a public repository's workflow artifacts, and this one is uploaded before any
publication gate runs. So the list below is the whole hand-off: no Terraform state, no plan, no raw AWS or Dependabot
response. Files that name the AWS account are written with it masked, as the published inventory is, and every file but
the two public feeds passes the screen published artifacts pass (scripts/lib/_screen.py).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _screen  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCREEN = REPO / "scripts" / "lib" / "gitleaks.toml"

# Written with the account ID masked: the collectors keep real ARNs, which the live checks compare.
REDACT = (
    "build/system/inventory-components.json",
    "build/system/findings.json",
    "build/system/reconcile-system.json",
    "infrastructure/validations.json",
    "infrastructure/detection.json",
    "infrastructure/manual-settings.json",
    "infrastructure/trust-root-plan.json",
)
# CISA's and FIRST's published feeds, as the detection gate checked them.
PUBLIC = ("infrastructure/kev-catalog.json", "infrastructure/epss-scores.csv.gz")
# Written only when a detect-and-recover gate recorded an event.
OPTIONAL = ("infrastructure/gate-events.jsonl",)
FILES = REDACT + PUBLIC + OPTIONAL + (
    "build/system/resource-references.json",
    "infrastructure/previous-vdr-report.json",
    "infrastructure/opa-policy-bundle.tar.gz",
    "infrastructure/opa-policy-bundle.tar.gz.bundle",
)
# The checks job's results. A saved plan embeds the whole Terraform state, so the system job plans again instead.
PLAN_FILES = ("infrastructure/validations.json", "infrastructure/trust-root-plan.json")
# The refresh: the published inventory it is bound to, as signed, and whatever its checks got to. After a failed check
# the package build only records the day's metrics; it rebuilds a report only when every one of these passed its gate.
NIGHTLY_FILES = ("infrastructure/ksi-signal.json", "infrastructure/ksi-signal.bundle")
NIGHTLY_COLLECTED = ("build/system/findings.json", "build/system/reconcile-system.json", "infrastructure/detection.json",
                     "infrastructure/previous-vdr-report.json") + PUBLIC + OPTIONAL


def main(argv):
    mode = argv[0] if argv and argv[0] in ("--plan", "--nightly") else None
    if len(argv) != 1 + bool(mode) or argv[-1].startswith("-"):
        print("usage: pack-handoff.py [--plan | --nightly] OUT", file=sys.stderr)
        return 2
    if mode == "--nightly":
        n = _screen.pack(REPO, argv[-1], NIGHTLY_FILES + NIGHTLY_COLLECTED, SCREEN, optional=NIGHTLY_COLLECTED,
                         redact=[f for f in REDACT if f in NIGHTLY_COLLECTED], public=PUBLIC)
    elif mode:
        n = _screen.pack(REPO, argv[-1], PLAN_FILES, SCREEN, redact=PLAN_FILES)
    else:
        n = _screen.pack(REPO, argv[0], FILES, SCREEN, optional=OPTIONAL, redact=REDACT, public=PUBLIC)
    print(f"{'plan results' if mode == '--plan' else 'system hand-off'}: {n} files, screened")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
