#!/usr/bin/env python3
# =============================================================================
# BOUNDARY MAP BUILDER
# =============================================================================
# Builds the authorization-boundary map the trust center draws, on every deploy,
# from what the pipeline already knows is true:
#
#   nodes  = the canonical inventory's cloud and external-service components
#            (ksi-signal.json), placed into zones and groups by the operator's
#            classification (docs/boundary/boundary-classification.json), plus
#            the classification's declared nodes (actors outside the boundary,
#            services not yet inventoried);
#   edges  = which component's configuration names another, as the system
#            collected it from Terraform state for both stacks
#            (scripts/system/collect-references.py). That is what makes blast
#            radius and exposure paths computable. This builder never reads
#            state, which can hold secrets;
#   flows  = the classification's data-flow table, resolved against real nodes.
#
# Nothing here is drawn by hand. The map carries no ARNs, account IDs or email
# addresses (fail closed), because it is published and committed nowhere else.
# A component no rule places is reported as unclassified; the reconciliation gate
# fails the deploy on it (invariant l), so a new resource is classified in the
# same change that adds it.
#
#   build-boundary-graph.py --ksi-signal ksi-signal.json \
#       --classification ../docs/boundary/boundary-classification.json \
#       --references ../build/system/resource-references.json \
#       --offering ../data/cds/offering.json --vdr vdr-report.json \
#       --trust-root-plan trust-root-plan.json --output boundary-map.json
# =============================================================================

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _redact  # noqa: E402

SCHEMA = "samaydlette-boundary-map/1"

# The inventory's package and content components are not boundary resources.
NON_BOUNDARY_TYPES = {"npm_package", "pypi_package", "html_artifact"}

# Classification axes that are public by design (docs/policies/resource-tagging-standard.md).
PUBLIC_CLASSIFICATION = ("archetype", "data_sensitivity", "mission_criticality", "internet_reachable")


# -----------------------------------------------------------------------------
# Classification
# -----------------------------------------------------------------------------
def group_for(component_id: str, groups: list[dict[str, Any]]) -> dict[str, Any] | None:
    for g in groups:
        if any(fnmatch.fnmatchcase(component_id, pattern) for pattern in g.get("match", [])):
            return g
    return None


# -----------------------------------------------------------------------------
# Build
# -----------------------------------------------------------------------------
def finding_counts(vdr: dict[str, Any] | None) -> dict[str, dict[str, int]]:
    """Per-component finding counts from the VDR. A finding is open by its
    final_disposition: current_disposition is a label (vendor-dependency,
    under-investigation, ...) and does not close anything. risk_accepted
    records carry no final_disposition and are never open."""
    findings: dict[str, dict[str, int]] = {}
    for f in (vdr or {}).get("findings", []) + (vdr or {}).get("risk_accepted", []):
        cid = f.get("component_id")
        if not cid:
            continue
        agg = findings.setdefault(cid, {"total": 0, "open": 0, "blocking": 0, "kev": 0})
        agg["total"] += 1
        if (f.get("final_disposition") or f.get("current_disposition") or "open") == "open":
            agg["open"] += 1
        agg["blocking"] += bool(f.get("is_blocking"))
        agg["kev"] += bool(f.get("is_kev"))
    return findings


def build(
    signal: dict[str, Any],
    classification: dict[str, Any],
    references: dict[str, Any],
    offering: dict[str, Any],
    vdr: dict[str, Any] | None,
    trust_root_plan: dict[str, Any] | None,
    commit: str,
    now: str,
) -> dict[str, Any]:
    groups = classification["groups"]
    # The hand-off is redacted by its collector; the inventory and the plan are
    # redacted here the same way (scripts/lib/_redact.py).
    signal = _redact.redact(signal)
    trust_root_plan = _redact.redact(trust_root_plan)

    components = [c for c in signal.get("components", []) if c.get("type") not in NON_BOUNDARY_TYPES]

    described = references["components"]
    missing = sorted(c["component_id"] for c in components if c["component_id"] not in described)
    if missing:
        sys.exit("build-boundary-graph: the resource references do not describe " + ", ".join(missing)
                 + "; rerun scripts/system/collect-references.py over this build's inventory")
    address_component = {a: cid for cid, d in described.items() for a in d["addresses"]}

    # Findings per component (the VDR resolves each finding's component).
    findings = finding_counts(vdr)

    pending_addresses = {c["address"] for c in (trust_root_plan or {}).get("changes", [])}

    nodes: list[dict[str, Any]] = []
    unclassified: list[str] = []

    for c in components:
        cid = c["component_id"]
        attrs = c.get("attributes") or {}
        g = group_for(cid, groups)
        if g is None:
            unclassified.append(cid)
        tf_address = str(attrs.get("tf_address") or "")
        flags: list[str] = list(described[cid]["flags"])
        if tf_address and tf_address in pending_addresses:
            flags.append("change pending apply")

        cls = attrs.get("classification") or {}
        node: dict[str, Any] = {
            "id": cid,
            "name": described[cid]["name"],
            "type": c.get("type"),
            "kind": "collected",
            "group": g["key"] if g else "unclassified",
            "zone": g["zone"] if g else "unclassified",
            "classification": {k: cls[k] for k in PUBLIC_CLASSIFICATION if k in cls},
        }
        if attrs.get("function"):
            node["function"] = attrs["function"]
        if attrs.get("region"):
            node["region"] = attrs["region"]
        if attrs.get("managed_by") == "bootstrap" or attrs.get("tf_module") == "bootstrap":
            node["managed_by"] = "operator-applied bootstrap stack"
        if flags:
            node["flags"] = flags
        if cid in findings:
            node["findings"] = findings[cid]
        nodes.append(node)

    for d in classification.get("declared", []):
        nodes.append({
            "id": f"declared:{d['key']}",
            "name": d["label"],
            "type": d["kind"],
            "kind": d["kind"],
            "group": f"declared-{d['zone']}",
            "zone": d["zone"],
            "why": d.get("why"),
        })

    node_ids = {n["id"] for n in nodes}

    # --- Flows ------------------------------------------------------------------
    def resolve(ref: dict[str, str]) -> list[str]:
        if "declared" in ref:
            nid = f"declared:{ref['declared']}"
            return [nid] if nid in node_ids else []
        return sorted(n["id"] for n in nodes if n["kind"] == "collected" and fnmatch.fnmatchcase(n["id"], ref["component"]))

    flows = []
    for f in classification.get("flows", []):
        hops_by_step = [resolve(ref) for ref in f["path"]]
        unmatched = [ref.get("component") or ref.get("declared") for ref, hop in zip(f["path"], hops_by_step, strict=True) if not hop]
        hops = [[a, b] for i in range(len(hops_by_step) - 1) for a in hops_by_step[i] for b in hops_by_step[i + 1]]
        flows.append({
            "id": f["id"], "label": f["label"], "protocol": f.get("protocol"), "auth": f.get("auth"),
            "encryption": f.get("encryption"), "data": f.get("data"), "note": f.get("note"),
            "hops": hops, "unmatched_endpoints": unmatched,
        })

    group_list = [{"key": g["key"], "label": g["label"], "zone": g["zone"]} for g in groups
                  if any(n["group"] == g["key"] for n in nodes)]
    for zone_key in sorted({n["zone"] for n in nodes if n["kind"] != "collected"}):
        group_list.append({"key": f"declared-{zone_key}", "label": "Actors" if zone_key == "outside" else "Declared, not inventoried", "zone": zone_key})
    if unclassified:
        group_list.append({"key": "unclassified", "label": "Unclassified: no rule places these", "zone": "unclassified"})
    zone_list = [z for z in classification["zones"] if any(n["zone"] == z["key"] for n in nodes) or z["key"] == "leveraged"]
    if unclassified:
        zone_list.append({"key": "unclassified", "label": "Unclassified"})

    all_flags = [f for n in nodes for f in n.get("flags", [])]
    health = {
        "unclassified": len(unclassified),
        "untagged": all_flags.count("untagged"),
        "classification_tags_incomplete": all_flags.count("classification tags incomplete"),
        # Every pending change counts, not only those that land on a node: a
        # resource the inventory does not model (a group's inline policy) is
        # still a trust-root change awaiting the operator's apply.
        "pending_trust_root_changes": len(pending_addresses),
        "declared_not_inventoried": sum(1 for n in nodes if n["kind"] == "not_inventoried"),
        "flows_with_unmatched_endpoint": sum(1 for f in flows if f["unmatched_endpoints"]),
    }

    return {
        "schema": SCHEMA,
        "generated_at": now,
        "commit": commit,
        "ksi_signal_id": signal.get("signal_id"),
        "source": {
            "inventory": "/.well-known/ksi-signal.json",
            "classification": "docs/boundary/boundary-classification.json",
            "terraform_states": references["terraform_states"],
            "trust_root_plan": (trust_root_plan or {}).get("status", "not provided"),
        },
        "health": health,
        "trust_root_changes": [
            {"address": c["address"], "actions": c.get("actions", []),
             "component": address_component.get(c["address"])}
            for c in sorted((trust_root_plan or {}).get("changes", []), key=lambda c: c["address"])
        ],
        "unclassified": unclassified,
        "zones": zone_list,
        "groups": group_list,
        "nodes": sorted(nodes, key=lambda n: (n["zone"], n["group"], n["name"])),
        "edges": [e for e in references["edges"] if e["source"] in node_ids and e["target"] in node_ids],
        "flows": flows,
        "leveraged": classification.get("leveraged"),
        "fips_modules": offering.get("cryptographic_modules", []),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the boundary map from the inventory, the classification and the system's resource references.")
    ap.add_argument("--ksi-signal", default="ksi-signal.json")
    ap.add_argument("--classification", default="../docs/boundary/boundary-classification.json")
    ap.add_argument("--references", default="../build/system/resource-references.json",
                    help="what the system says its resources reference (scripts/system/collect-references.py)")
    ap.add_argument("--offering", default="../data/cds/offering.json")
    ap.add_argument("--vdr", default="vdr-report.json")
    ap.add_argument("--trust-root-plan", default="trust-root-plan.json")
    ap.add_argument("--commit", default="")
    ap.add_argument("--output", default="boundary-map.json")
    a = ap.parse_args()

    def load(path: str, required: bool = True) -> dict[str, Any] | None:
        p = Path(path)
        if not p.exists():
            if required:
                sys.exit(f"build-boundary-graph: missing input {path}")
            return None
        return json.loads(p.read_text())

    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    graph = build(
        load(a.ksi_signal) or {}, load(a.classification) or {}, load(a.references) or {},
        load(a.offering, required=False) or {}, load(a.vdr, required=False),
        load(a.trust_root_plan, required=False), a.commit, now,
    )
    text = json.dumps(graph, indent=1, ensure_ascii=False) + "\n"
    _redact.refuse_private(text, "build-boundary-graph")
    Path(a.output).write_text(text)
    h = graph["health"]
    print(f"boundary map: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges, {len(graph['flows'])} flows; "
          f"{h['unclassified']} unclassified, {h['untagged']} untagged, "
          f"{h['flows_with_unmatched_endpoint']} flow(s) with an unmatched endpoint")


if __name__ == "__main__":
    main()
