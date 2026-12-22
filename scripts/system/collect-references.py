#!/usr/bin/env python3
"""Collect what each inventoried resource references, from Terraform state (system layer).

Terraform state holds secret values, so it never leaves the job that reads it. This script reduces it to what the
boundary map needs and writes that as a hand-off (build/system/resource-references.json) the package layer reads:

- for every cloud and external component of the collected inventory: its public name, the Terraform addresses that
  describe it, and whether its classification tags are missing;
- which component's configuration names which other component (by ARN, id or name, including inside policy documents).

It carries component IDs, names, resource types and addresses, never a resource's values. It refuses to write an ARN,
an AWS account ID or an email address (scripts/lib/_redact.py).

    collect-references.py --state tfstate-main.json --state tfstate-bootstrap.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _redact  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCHEMA = "resource-references/1"

# The inventory's software and content components are not cloud resources; the boundary map does not draw them.
NON_BOUNDARY_TYPES = {"npm_package", "pypi_package", "html_artifact"}
CLASSIFICATION_TAGS = ("DataSensitivity", "MissionCriticality", "InternetReachable", "AgencyScope", "OwnerRole", "Archetype")

# Resources that exist to connect two components. When one of these names
# several components, they are linked to each other. Anything else that is not
# itself a component (a policy-document data source, an uninventoried role) is
# ignored: it would link everything it merely mentions, and blast radius would
# stop meaning anything.
CONNECTOR_TYPES = {
    "aws_lambda_permission",
    "aws_lambda_event_source_mapping",
    "aws_cloudwatch_event_target",
    "aws_apigatewayv2_integration",
    "aws_apigatewayv2_stage",
    "aws_apigatewayv2_authorizer",
    "aws_cognito_user_pool_client",
    "aws_cognito_user_pool_domain",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_logging",
    "aws_s3_bucket_notification",
    "aws_sns_topic_policy",
    "aws_sns_topic_subscription",
    "aws_cloudwatch_log_resource_policy",
    "aws_route53_query_log",
    "aws_route53_record",
    "aws_iam_role_policy_attachment",
    "aws_kms_alias",
}

# A name two components share (an EventBridge rule and the Lambda it invokes are
# both called "samaydlette-com-opa-compliance") identifies neither on its own.
# Where the attribute holding it says what kind of thing it names, that settles
# it: an event target's "rule" is a rule, a permission's "function_name" a function.
REFERENCE_TYPE_HINTS = {
    "rule": "event_schedule",
    "function_name": "function",
    "user_pool_id": "identity_provider",
    "zone_id": "dns_zone",
    "hosted_zone_id": "dns_zone",
    "bucket": "object_store",
    "role": "iam_role",
    "role_name": "iam_role",
    "api_id": "api_gateway",
    "certificate_arn": "tls_certificate",
    "acm_certificate_arn": "tls_certificate",
}

# Values too generic to identify a resource by exact match.
MIN_IDENTITY_LEN = 6
# Policy documents and similar blobs are scanned for ARNs; skip anything larger
# (Lambda packages' hashes and archives are not references).
MAX_SCAN_LEN = 200_000


# -----------------------------------------------------------------------------
# Terraform state (either `terraform show -json` output or a raw v4 state file)
# -----------------------------------------------------------------------------
def state_resources(state: dict[str, Any]) -> Iterable[dict[str, Any]]:
    """Yield {address, type, mode, values} for every resource instance."""
    if "values" in state:  # terraform show -json
        def walk(module: dict[str, Any]) -> Iterable[dict[str, Any]]:
            for r in module.get("resources", []):
                yield {"address": r["address"], "type": r["type"], "mode": r.get("mode", "managed"), "values": r.get("values") or {}}
            for child in module.get("child_modules", []):
                yield from walk(child)
        yield from walk(state.get("values", {}).get("root_module", {}))
        return
    for r in state.get("resources", []):  # raw v4 state
        prefix = "data." if r.get("mode") == "data" else ""
        for inst in r.get("instances", []):
            key = inst.get("index_key")
            suffix = "" if key is None else (f"[{key}]" if isinstance(key, int) else f'["{key}"]')
            yield {
                "address": f"{prefix}{r['type']}.{r['name']}{suffix}",
                "type": r["type"],
                "mode": r.get("mode", "managed"),
                "values": inst.get("attributes") or {},
            }


def keyed_strings(value: Any, key: str | None = None) -> Iterable[tuple[str | None, str]]:
    """Every string in a resource's values, with the attribute name it sits under."""
    if isinstance(value, str):
        if len(value) <= MAX_SCAN_LEN:
            yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from keyed_strings(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from keyed_strings(v, key)


def url_tail(value: str) -> str | None:
    """The last path segment of an https URL: a Cognito issuer URL ends in its pool id."""
    if not value.startswith("https://"):
        return None
    tail = value.rstrip("/").rsplit("/", 1)[-1]
    return tail if len(tail) >= MIN_IDENTITY_LEN else None


def display_name(
    component: dict[str, Any],
    resource_values: dict[str, Any] | None = None,
    kms_aliases: dict[str, str] | None = None,
) -> str:
    """A public, human name: the resource's own name, never its ARN or an opaque id."""
    attrs = component.get("attributes") or {}
    values = resource_values or {}
    ctype = component.get("type")
    if ctype == "kms_key":
        alias = (kms_aliases or {}).get(str(values.get("key_id") or values.get("id") or ""))
        if alias:
            return alias.removeprefix("alias/")
    if ctype == "cdn_distribution" and values.get("aliases"):
        return f"{sorted(values['aliases'])[0]} (CloudFront)"
    if ctype == "tls_certificate" and values.get("domain"):
        return f"{values['domain']} (ACM)"
    if ctype == "dns_zone" and values.get("name"):
        return f"{str(values['name']).rstrip('.')} (Route 53)"
    for key in ("name", "function_name", "policy_name"):
        if isinstance(attrs.get(key), str) and attrs[key]:
            return attrs[key]
    # Terraform's own name for the resource beats an opaque service id (an API
    # Gateway id, a Cognito pool id).
    name = (resource_values or {}).get("name")
    if isinstance(name, str) and name and not name.startswith("arn:"):
        return name
    native = str(component.get("native_id") or "")
    if native.startswith("arn:"):
        resource = native.split(":", 5)[-1]
        if resource.startswith("log-group:"):
            return resource[len("log-group:"):].removesuffix(":*")
        return resource.split("/")[-1].split(":")[-1]
    if native.startswith("iam-role-policy::"):
        return native.split("/")[-1]
    return component["component_id"].split("::")[-1]


def collect(components: list[dict[str, Any]], states: list[dict[str, Any]]) -> dict[str, Any]:
    # Both sides are redacted the same way, so an ARN matches whichever side carried the account ID.
    components = [_redact.redact(c) for c in components if c.get("type") not in NON_BOUNDARY_TYPES]
    states = [_redact.redact(st) for st in states]

    resources: list[dict[str, Any]] = []
    for st in states:
        resources.extend(state_resources(st))
    by_address: dict[str, dict[str, Any]] = {}
    for r in resources:
        by_address.setdefault(r["address"], r)
    managed_by_arn = {str(r["values"]["arn"]): r for r in resources
                      if r["mode"] == "managed" and isinstance(r["values"].get("arn"), str)}
    kms_aliases = {
        str(r["values"].get("target_key_id")): str(r["values"].get("name"))
        for r in resources
        if r["type"] == "aws_kms_alias" and r["values"].get("target_key_id") and r["values"].get("name")
    }

    described: dict[str, dict[str, Any]] = {}
    owners: dict[str, set[str]] = {}  # exact identifier -> the components it names
    component_type: dict[str, str] = {}
    arn_index: list[tuple[str, str]] = []  # (ARN, component_id) for substring matches in documents
    resource_component: dict[str, str] = {}  # terraform address -> component_id

    for c in components:
        cid = c["component_id"]
        attrs = c.get("attributes") or {}
        tf_address = str(attrs.get("tf_address") or "")
        res = by_address.get(tf_address) if tf_address else None
        if res is not None:
            resource_component[tf_address] = cid
        # A resource one stack manages and another reads (the CloudFront
        # distribution: managed by the bootstrap stack, a data source in the
        # application stack) is described fully only by the managed instance.
        managed = managed_by_arn.get(str(c.get("native_id") or ""))
        if managed is not None and (res is None or res["mode"] != "managed"):
            resource_component[managed["address"]] = cid
            res = managed
        component_type[cid] = str(c.get("type") or "")

        flags: list[str] = []
        if res is not None and res["mode"] == "managed" and "tags_all" in res["values"]:
            tags = res["values"]["tags_all"]
            if not tags:
                flags.append("untagged")
            elif not all(k in tags for k in CLASSIFICATION_TAGS):
                flags.append("classification tags incomplete")
        described[cid] = {"name": display_name(c, (res or {}).get("values"), kms_aliases), "flags": flags}

        candidates = [c.get("native_id"), attrs.get("id"), attrs.get("name"), attrs.get("function_name")]
        if res is not None:
            candidates += [res["values"].get(k) for k in ("arn", "id", "name", "bucket")]
            if c.get("type") == "cdn_distribution":
                # DNS alias records name the distribution by its domain.
                candidates.append(res["values"].get("domain_name"))
        for value in candidates:
            if isinstance(value, str) and len(value) >= MIN_IDENTITY_LEN:
                owners.setdefault(value, set()).add(cid)
        native = str(c.get("native_id") or "")
        if native.startswith("arn:") and len(native) > 20:
            arn_index.append((native, cid))

    # A bucket, a DNS zone and a certificate can all be called "samaydlette.com";
    # a shared name is evidence of a reference only where a type hint settles it.
    identity = {v: next(iter(cs)) for v, cs in owners.items() if len(cs) == 1}
    shared = {v: cs for v, cs in owners.items() if len(cs) > 1}

    def resolve_value(key: str | None, value: str) -> str | None:
        hit = identity.get(value)
        if hit:
            return hit
        want = REFERENCE_TYPE_HINTS.get(key or "")
        if want and value in shared:
            typed = [cid for cid in shared[value] if component_type.get(cid) == want]
            if len(typed) == 1:
                return typed[0]
        tail = url_tail(value)
        return identity.get(tail) if tail else None

    # --- Reference graph --------------------------------------------------------
    edges: dict[tuple[str, str], set[str]] = {}

    def link(a: str, b: str, via: str) -> None:
        if a != b:
            edges.setdefault((a, b), set()).add(via)

    for r in resources:
        refs: set[str] = set()
        for key, s in keyed_strings(r["values"]):
            hit = resolve_value(key, s)
            if hit:
                refs.add(hit)
                continue
            if "arn:" in s:
                for arn, cid in arn_index:
                    if arn in s:
                        refs.add(cid)
        owner = resource_component.get(r["address"])
        if owner:
            for ref in refs:
                link(owner, ref, r["type"])
        elif r["mode"] == "managed" and r["type"] in CONNECTOR_TYPES:
            # A connecting resource (an event target, a permission, a policy
            # attachment) links the components it names to one another.
            ordered = sorted(refs)
            for i, a in enumerate(ordered):
                for b in ordered[i + 1:]:
                    link(a, b, r["type"])

    for cid, d in described.items():
        d["addresses"] = sorted(a for a, owner in resource_component.items() if owner == cid)
    return {
        "schema": SCHEMA,
        "terraform_states": len(states),
        "components": dict(sorted(described.items())),
        "edges": [{"source": a, "target": b, "via": sorted(v)} for (a, b), v in sorted(edges.items())],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--state", action="append", required=True, help="terraform show -json output or raw state (repeatable)")
    ap.add_argument("--inventory", default=str(REPO / "build" / "system" / "inventory-components.json"))
    ap.add_argument("--output", default=str(REPO / "build" / "system" / "resource-references.json"))
    a = ap.parse_args()

    # A state named but absent or empty is an error: a map built without it would miss connections and not say so.
    try:
        states = [json.loads(Path(p).read_text(encoding="utf-8")) for p in a.state]
        components = json.loads(Path(a.inventory).read_text(encoding="utf-8"))["components"]
    except (OSError, ValueError, KeyError) as e:
        # The file name only: a parse error can quote state.
        sys.exit(f"collect-references: cannot read the inventory or a Terraform state ({type(e).__name__})")
    doc = collect(components, states)
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    _redact.refuse_private(text, "collect-references")
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"resource references: {len(doc['components'])} components, {len(doc['edges'])} connections, "
          f"from {len(states)} Terraform state(s)")


if __name__ == "__main__":
    main()
