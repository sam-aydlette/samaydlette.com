#!/usr/bin/env python3
"""Check the policy rules' KSI annotations against the KSI catalog.

Every violation rule in infrastructure/policy/ carries a METADATA block with
`custom.ksi_ids`. The FedRAMP KSI catalog (infrastructure/schemas/ksi-catalog.json)
is the single source of truth for which KSIs exist, and for the NIST SP 800-53
controls each one maps to; rules name KSIs only. This script fails CI when a
rule's annotation drifts from the catalog:

  1. every declared ksi_id must exist in the catalog;
  2. a rule with no ksi_ids must declare `framework:`, naming the other
     framework it traces to (e.g. Section 508);
  3. a rule declaring ksi_ids must declare custom.resource_types (the
     Terraform types it evaluates, or ["*"]) for the KSI method count;
  4. every rule-scoped annotation on a `violations` rule must carry the
     required custom fields (id, category, severity).

Usage: python3 scripts/package/check-policy-annotations.py [--policy-dir DIR]
Requires `opa` on PATH (the pinned version from the workflow).
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CATALOG = REPO / "infrastructure" / "schemas" / "ksi-catalog.json"
REQUIRED_CUSTOM_FIELDS = ("id", "category", "severity")


def load_catalog_ksis():
    """The KSI ids the catalog defines."""
    catalog = json.loads(CATALOG.read_text())
    return {indicator["id"]
            for family in (catalog.get("KSI") or {}).values()
            for indicator in family.get("indicators", []) or []}


def load_rule_annotations(policy_dir):
    out = subprocess.run(
        ["opa", "inspect", "-a", str(policy_dir), "--format", "json"],
        capture_output=True, text=True, check=True,
    )
    doc = json.loads(out.stdout)
    rules = []
    for entry in doc.get("annotations", []) or []:
        ann = entry.get("annotations") or {}
        if ann.get("scope") != "rule":
            continue
        path = ".".join(
            str(p.get("value")) for p in entry.get("path", [])[1:]
        )
        if not path.endswith(".violations"):
            continue
        rules.append({
            "path": path,
            "file": (entry.get("location") or {}).get("file", "?"),
            "row": (entry.get("location") or {}).get("row", 0),
            "title": ann.get("title", ""),
            "custom": ann.get("custom") or {},
        })
    return rules


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy-dir", default=str(REPO / "infrastructure" / "policy"))
    args = parser.parse_args()

    catalog_ksis = load_catalog_ksis()
    rules = load_rule_annotations(args.policy_dir)

    if not rules:
        print("ERROR: no annotated violations rules found — the policy tree "
              "moved or annotations were stripped.", file=sys.stderr)
        return 1

    errors = []
    for rule in rules:
        where = f"{rule['file']}:{rule['row']} ({rule['custom'].get('id', rule['title'])})"
        custom = rule["custom"]

        for field in REQUIRED_CUSTOM_FIELDS:
            if not custom.get(field):
                errors.append(f"{where}: missing required custom field '{field}'")

        ksi_ids = custom.get("ksi_ids")
        if not isinstance(ksi_ids, list):
            errors.append(f"{where}: custom.ksi_ids must be present (an empty list is allowed "
                          "only with a 'framework' field naming the other framework)")
            continue

        if not ksi_ids:
            if not custom.get("framework"):
                errors.append(f"{where}: no KSI lineage and no 'framework' declaring "
                              "an alternative framework")
            continue

        # The KSI method count (policies/compliance/ksi.rego) credits a rule
        # only where a resource of these types was evaluated.
        types = custom.get("resource_types")
        if ksi_ids and (not isinstance(types, list)
                        or not all(isinstance(t, str) and (t == "*" or t.startswith("aws_")) for t in types)):
            errors.append(f"{where}: declares ksi_ids without custom.resource_types "
                          "(a list of Terraform types, or [\"*\"])")
        for flag in ("runtime_only", "plan_only"):
            if flag in custom and not isinstance(custom[flag], bool):
                errors.append(f"{where}: custom.{flag} must be true or false")
        if custom.get("runtime_only") and custom.get("plan_only"):
            errors.append(f"{where}: a rule cannot be both runtime_only and plan_only")

        unknown = [k for k in ksi_ids if k not in catalog_ksis]
        if unknown:
            errors.append(f"{where}: ksi_ids not in the catalog: {unknown}")

    if errors:
        print("Policy annotation / KSI catalog mismatches:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"OK: {len(rules)} annotated violation rules consistent with the KSI catalog")
    return 0


if __name__ == "__main__":
    sys.exit(main())
