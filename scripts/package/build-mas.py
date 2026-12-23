#!/usr/bin/env python3
"""The Minimum Assessment Scope: /.well-known/minimum-assessment-scope.json and .md.

    build-mas.py --ksi-signal ksi-signal.json --output minimum-assessment-scope.json --md-output minimum-assessment-scope.md

Joins what the pipeline already holds, so the scope cannot drift from it:

  MAS-CSO-IIR  every component of the canonical inventory, in a set that says why it is in scope: a group of the
               boundary classification, or the software and page sets. What is left out carries its reason.
  MAS-CSO-FLO  the classification's data-flow table, resolved against the inventory. A resource's security category is
               the one the inventory records; a flow's is the highest of its endpoints'.
  MAS-CSO-MDI  what every data store, log and external service holds, any personal data, and how long it is kept.
  MAS-CSO-TPR  the rule's four fields for every external service and for the cloud platform.

Fails closed on a component with no set, category, flow or reason; a flow that names something that does not exist; a
data store with no metadata entry; a third-party resource with no complete record. The scope starts from what
counts as customer data, and each resource is in it for one of the reasons the operator set. An input the operator has not
decided is published as a draft, labeled so: publishing a draft does not decide it, and it earns no credit.
"""

import argparse
import fnmatch
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _redact  # noqa: E402
from _common import commit as _commit, fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
INPUTS = REPO / "data" / "minimum-assessment-scope.json"
THIRD_PARTY = REPO / "data" / "third-party-components.json"
CLASSIFICATION = REPO / "docs" / "boundary" / "boundary-classification.json"
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"
OBJECTIVES = ("confidentiality", "integrity", "availability")
LEVELS = ("not-applicable", "low", "moderate", "high")
TPR_FIELDS = ("usage_and_configuration", "justification", "mitigations", "compensating_controls")
DRAFT = "draft, awaiting the operator"
DERIVATION = (
    "Built on every deploy from this build's inventory (ksi-signal.json), the boundary classification "
    "(docs/boundary/boundary-classification.json: groups and data flows), the scope inputs "
    "(data/minimum-assessment-scope.json) and the third-party records (data/third-party-components.json). Every "
    "component in the inventory is in scope, for one of the reasons below. Each keeps the FIPS 199 security category the inventory gives it, and a "
    "flow takes the highest category of its endpoints for each objective. The build stops if a component has no set, "
    "category, flow or reason, if a flow names something that does not exist, if a data store has no metadata entry, "
    "or if a third-party resource has no complete record."
)


def _text(v):
    return isinstance(v, str) and bool(v.strip())


def _status(rec):
    """Decided only when the operator's name and a date are both recorded."""
    return "decided" if _text(rec.get("decided_by")) and _text(rec.get("decided_on")) else DRAFT


def _lookup(table, cid, ctype=None):
    """The entry for a component: its own ID, then a glob, then its type."""
    if cid in table:
        return table[cid]
    glob = next((k for k in table if "*" in k and fnmatch.fnmatchcase(cid, k)), ctype)
    return table.get(glob)


def category_problem(cat):
    if not isinstance(cat, dict) or any(cat.get(o) not in LEVELS for o in OBJECTIVES):
        return "has no security category"
    if all(cat[o] == "not-applicable" for o in OBJECTIVES):
        return "has no security category: the inventory gives every objective as not applicable"
    return None


def high_water(cats):
    return {o: max((c[o] for c in cats), key=LEVELS.index) for o in OBJECTIVES}


def scope_sets(classification, inputs):
    """[(key, label, zone, set entry, matches)] in order: the type sets, then the classification's groups."""
    out = []
    for key, s in inputs["sets"].items():
        if "types" in s:
            out.append((key, s["label"], "system", s, lambda c, t=frozenset(s["types"]): c.get("type") in t))
    for g in classification["groups"]:
        out.append((g["key"], g["label"], g["zone"], inputs["sets"].get(g["key"]) or {},
                    lambda c, m=tuple(g["match"]): any(fnmatch.fnmatchcase(c["component_id"], p) for p in m)))
    return out


def in_scope(entry, cid):
    """{reason, why}: a resource's own, or its set's."""
    own = _lookup(entry.get("resources") or {}, cid) or entry
    return {"reason": own.get("reason"), "why": own.get("why")}


def flows(classification, by_id):
    """(flows, {component: [flow id]}, problems)."""
    declared = {d["key"] for d in classification["declared"]}
    out, on, problems = [], {}, []
    for f in classification["flows"]:
        steps, cats = [], []
        for ref in f["path"]:
            if "declared" in ref:
                hit = [ref["declared"]] if ref["declared"] in declared else []
                steps.append({"outside": ref["declared"]})
            else:
                hit = sorted(i for i in by_id if fnmatch.fnmatchcase(i, ref["component"]))
                steps.append({"components": hit})
                cats += [by_id[i]["security_category"] for i in hit if not category_problem(by_id[i].get("security_category"))]
                for i in hit:
                    on.setdefault(i, []).append(f["id"])
            if not hit:
                problems.append(f"flow {f['id']} names {ref.get('component') or ref.get('declared')}, which does not exist")
        if not cats:
            problems.append(f"flow {f['id']} has no security category: no endpoint has one")
        out.append({"id": f["id"], "label": f["label"], "path": steps,
                    "security_category": high_water(cats) if cats else None,
                    **{k: f[k] for k in ("protocol", "auth", "encryption", "data", "note") if f.get(k)}})
    return out, on, problems


def metadata(components, inputs):
    out, problems = [], []
    for c in components:
        if c["type"] not in inputs["data_store_types"]:
            continue
        cid, m = c["component_id"], _lookup(inputs["metadata"], c["component_id"])
        if m is None:
            problems.append(f"{cid} ({c['type']}) has no metadata entry in data/minimum-assessment-scope.json")
        elif not (_text(m.get("holds")) and _text(m.get("retention")) and isinstance(m.get("personal_data"), list)):
            problems.append(f"{cid}'s metadata entry needs holds, personal_data and retention")
        else:
            out.append({"component": cid, "holds": m["holds"], "personal_data": m["personal_data"],
                        "retention": m["retention"], **({"retention_days": m["retention_days"]} if "retention_days" in m else {})})
    return out, problems


def third_party(components, classification, doc):
    """The rule's four fields for each external service and the cloud platform beneath the offering."""
    platform = classification["leveraged"]
    wanted = [(c["component_id"], (c.get("attributes") or {}).get("name") or c["component_id"],
               doc["components"].get(c["component_id"])) for c in components if c["type"] == "external_service"]
    wanted.append((f"leveraged::{platform['package_id']}", platform["name"],
                   (doc.get("leveraged") or {}).get(platform["package_id"])))
    out, problems = [], []
    for cid, name, rec in wanted:
        if rec is None:
            problems.append(f"{cid} has no third-party record in data/third-party-components.json")
            continue
        missing = [f for f in TPR_FIELDS if not _text(rec.get(f))]
        if missing:
            problems.append(f"{cid}'s third-party record lacks {', '.join(missing)}")
            continue
        out.append({"id": cid, "name": name, "status": _status(rec), **{f: rec[f] for f in TPR_FIELDS},
                    **({"unknown": rec["unknown"]} if _text(rec.get("unknown")) else {}),
                    "upstream_offering": rec.get("upstream_offering") or "not recorded",
                    **{k: rec[k] for k in ("drafted_by", "decided_by", "decided_on") if rec.get(k)}})
    return out, problems


def build(signal, inputs, classification, tpr, profile, now, commit):
    """(document, problems). A document with problems is never written."""
    signal = _redact.redact(signal)
    components = sorted(signal.get("components") or [], key=lambda c: c["component_id"])
    problems = [] if components else ["the inventory has no components"]
    by_id = {c["component_id"]: c for c in components}
    flow_list, on, p = flows(classification, by_id)
    problems += p
    sets, resources = scope_sets(classification, inputs), []
    for c in components:
        cid, ctype = c["component_id"], c["type"]
        s = next((s for s in sets if s[4](c)), None)
        if s is None:
            problems.append(f"{cid} ({ctype}) has no place in the scope: no set or boundary group holds it")
        why = in_scope(s[3], cid) if s else {"reason": None, "why": None}
        if s and not (why["reason"] in inputs["reasons"] and _text(why["why"])):
            problems.append(f"{cid} is in the set {s[0]}, which says no reason for being in scope")
        bad = category_problem(c.get("security_category"))
        if bad:
            problems.append(f"{cid} {bad}")
        r = {"component": cid, "type": ctype, "set": s[0] if s else None, "in_scope_because": why["reason"],
             "why_in_scope": why["why"], "security_category": c.get("security_category"),
             "function": (c.get("attributes") or {}).get("function")}
        if cid in on:
            r["flows"] = on[cid]
        else:
            r["no_flow"] = _lookup(inputs["no_flow"], cid, ctype)
            if not _text(r["no_flow"]):
                problems.append(f"{cid} ({ctype}) is on no flow and gives no reason")
        resources.append(r)
    used = {r["set"] for r in resources}
    metadata_list, p = metadata(components, inputs)
    problems += p
    third, p = third_party(components, classification, tpr)
    problems += p
    problems += [f"excluded resource {e.get('resource')!r} gives no reason" for e in inputs["excluded"] if not _text(e.get("reason"))]
    problems += [f"other resource {o.get('resource')!r} gives no reason" for o in inputs["other_resources"]
                 if o.get("reason") not in inputs["reasons"] or not _text(o.get("why"))]
    return {
        "schema": "minimum-assessment-scope/1",
        "emitted_at": now.isoformat(),
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),
        "commit": commit,
        "ksi_signal_id": signal.get("signal_id"),
        "about": "A proof of concept. Nothing here is certified or authorized, and the system holds no federal data.",
        "impact_level": profile["impact_level_canonical"],
        "derivation": DERIVATION,
        "customer_data": inputs["customer_data"],
        "reasons": inputs["reasons"],
        "inputs_status": {"customer_data_and_reasons": _status(inputs["decisions"]["scope"]),
                          "metadata_and_exclusions": _status(inputs["decisions"]["details"]),
                          "third_party_records": f"{sum(t['status'] == 'decided' for t in third)} of {len(third)} decided"},
        "open": inputs["open"],
        "sets": [{"key": k, "label": lb, "zone": z, "in_scope_because": e.get("reason"), "why_in_scope": e.get("why"),
                  "resources": sum(r["set"] == k for r in resources)} for k, lb, z, e, _ in sets if k in used],
        "information_resources": resources,
        # People and paper are information resources too. They carry the whole system's recorded category.
        "other_information_resources": [
            {**o, "security_category": {x: profile["fips_199"][x] for x in OBJECTIVES}} for o in inputs["other_resources"]],
        "excluded": [{"resource": e["resource"], "reason": e.get("reason")} for e in inputs["excluded"]]
        + [{"resource": d["label"], "reason": d.get("why")} for d in classification["declared"]],
        "flows": flow_list,
        "metadata": metadata_list,
        "third_party_information_resources": third,
    }, problems


def _cat(c):
    return "/".join(c[o].replace("not-applicable", "n/a") for o in OBJECTIVES)


def _row(*cells):
    return "| " + " | ".join(str(c or "").replace("|", "/").replace("\n", " ") for c in cells) + " |"


def render_markdown(d):
    status, data, reasons = d["inputs_status"], d["customer_data"], d["reasons"]
    draft = status["metadata_and_exclusions"]
    out = ["# Minimum Assessment Scope", "", d["about"], "",
           f"- **Impact level:** {d['impact_level']}",
           f"- **Customer data definition and reasons:** {status['customer_data_and_reasons']}",
           f"- **Metadata and exclusions:** {draft}",
           f"- **Third-party records:** {d['inputs_status']['third_party_records']}; the rest are drafts",
           f"- **Built:** {d['emitted_at']} from inventory `{d['ksi_signal_id']}`", "",
           "## How this is derived", "", d["derivation"], "", "Still open:", "", *[f"- {o}" for o in d["open"]], "",
           "## The data the scope starts from", "", data["statement"], "",
           f"- **Customer data:** {'; '.join(data['data'])}",
           f"- **Metadata about it:** {'; '.join(data['metadata'])}",
           f"- **Never arrives:** {'; '.join(data['never_arrives'])}", "",
           "## What is in scope and why (MAS-CSO-IIR)", "",
           "A resource is in scope for one of these reasons:", "", *[f"- {r}" for r in reasons.values()], "",
           "| Set | Resources | Reason | Why |", "|---|---|---|---|",
           *[_row(s["label"], s["resources"], reasons[s["in_scope_because"]], s["why_in_scope"]) for s in d["sets"]],
           *[_row(o["resource"], "", reasons[o["reason"]], o["why"]) for o in d["other_information_resources"]], "",
           "In a set, but in scope for a reason of their own:", "",
           *[f"- `{r['component']}`: {reasons[r['in_scope_because']]} {r['why_in_scope']}" for r in d["information_resources"]
             if r["why_in_scope"] != next(s["why_in_scope"] for s in d["sets"] if s["key"] == r["set"])], "",
           "Left out:", "", *[f"- **{e['resource']}.** {e['reason']}" for e in d["excluded"]], "",
           "## Resources and security categories (MAS-CSO-FLO)", "",
           "Each category is confidentiality/integrity/availability. Packages and pages are in the JSON file.", "",
           "| Resource | Category | Flows |", "|---|---|---|",
           *[_row(f"`{r['component']}`", _cat(r["security_category"]), ", ".join(r.get("flows", [])) or r.get("no_flow"))
             for r in d["information_resources"] if r["set"] not in ("software", "pages")], "",
           "## Information flows (MAS-CSO-FLO)", "",
           "| Flow | Category | Protocol | Access | Encryption | Data |", "|---|---|---|---|---|---|",
           *[_row(f"{f['id']}: {f['label']}", _cat(f["security_category"]), f.get("protocol"), f.get("auth"), f.get("encryption"),
                  f.get("data")) for f in d["flows"]], "",
           "## Metadata each store and log holds (MAS-CSO-MDI)", "", f"Status: {draft}.", "",
           "| Resource | Holds | Personal data | Kept |", "|---|---|---|---|",
           *[_row(f"`{m['component']}`", m["holds"], "; ".join(m["personal_data"]) or "None", m["retention"]) for m in d["metadata"]], "",
           "## Third-party information resources (MAS-CSO-TPR)", ""]
    for t in d["third_party_information_resources"]:
        out += [f"### {t['name']} ({t['status']})", "",
                f"- **General usage and configuration:** {t['usage_and_configuration']}",
                f"- **Justification for use:** {t['justification']}",
                f"- **Mitigations:** {t['mitigations']}",
                f"- **Compensating controls:** {t['compensating_controls']}",
                *([f"- **Not known:** {t['unknown']}"] if t.get("unknown") else []), ""]
    return "\n".join(out + ["_Source of truth: the signed `minimum-assessment-scope.json`._"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ksi-signal", default="ksi-signal.json")
    ap.add_argument("--inputs", default=str(INPUTS))
    ap.add_argument("--classification", default=str(CLASSIFICATION))
    ap.add_argument("--third-party", default=str(THIRD_PARTY))
    ap.add_argument("--output", default="minimum-assessment-scope.json")
    ap.add_argument("--md-output", default="minimum-assessment-scope.md")
    a = ap.parse_args(argv)
    docs = []
    for path in (a.ksi_signal, a.inputs, a.classification, a.third_party, SYSTEM_PROFILE):
        try:
            docs.append(json.loads(Path(path).read_text()))
        except (OSError, ValueError) as exc:
            sys.exit(f"::error::build-mas: cannot read {path} ({type(exc).__name__}) (fail-closed)")
    doc, problems = build(*docs, datetime.now(timezone.utc), _commit())
    if problems:
        for p in problems:
            print(f"::error::build-mas: {p}", file=sys.stderr)
        sys.exit(f"build-mas: {len(problems)} gap(s) in the Minimum Assessment Scope; nothing written (fail-closed)")
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    Path(a.md_output).write_text(render_markdown(doc) + "\n")
    print(f"minimum-assessment-scope: {len(doc['information_resources'])} resources, {len(doc['flows'])} flows, "
          f"{len(doc['metadata'])} metadata entries, third-party records {doc['inputs_status']['third_party_records']}")


if __name__ == "__main__":
    main()
