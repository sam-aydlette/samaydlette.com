#!/usr/bin/env python3
"""Reconciliation, system layer: the live system against the collected inventory.

  (a) completeness        — every live in-boundary resource is in the collected inventory (deny-by-default;
                            enumerated from live AWS, not state)
  (i) classification tags — live resource tags match the inventory's projected classification

The inventory is the one scripts/system/collect-inventory.py collects (build/system/inventory-components.json). The
package gate checks that the KSI signal carries exactly that inventory (the other half of (a)), so the published
inventory is reconciled with live reality end to end. See scripts/lib/_reconcile.py for the three gates.

Usage:
  reconcile-system.py --live                                  (CI)
  reconcile-system.py --live-fixture live-arns.json [--live-tags-fixture live-tags.json]   (tests)

Exit 0 only if every invariant it checks holds; it then writes its hand-off (build/system/reconcile-system.json).
Without --live or a fixture there is nothing live to compare, and (a) and (i) are recorded as deferred.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _gates  # noqa: E402
import _redact  # noqa: E402
from _reconcile import arn_key, fail, governed, inventory_native_ids, load_json, write_handoff  # noqa: E402

# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO = Path(__file__).resolve().parents[2]
GATE_MODES = REPO / "infrastructure" / "schemas" / "gate-modes.json"

INVENTORY = REPO / "build" / "system" / "inventory-components.json"
HANDOFF = REPO / "build" / "system" / "reconcile-system.json"


# ----------------------------------------------------------------------------
# (a) completeness — every live in-boundary resource appears in the inventory
# ----------------------------------------------------------------------------
# The set of services that define the boundary. Enumerated live (deny-by-default):
# anything returned here that is NOT in the inventory fails the gate. Adding a
# service to the boundary means adding it here AND mapping its type in the builder.
# The system's resources are named/aliased with this prefix. The completeness
# invariant enumerates only resources inside this boundary — a raw account sweep
# would include AWS-platform noise (AWS-managed KMS keys, unrelated resources)
# that are not components of THIS system. Drift within the boundary (a new
# system-named resource that is not inventoried) still fails the gate.
SYSTEM_PREFIX = "samaydlette"


def is_state_backend_bucket(name):
    """The Terraform remote-state bucket (<prefix>-tfstate) is management-plane
    infrastructure (bootstrap-provisioned, holds this stack's own state), not a
    per-deploy system resource, so it is excluded from the live completeness
    sweep. Matches the state-backend naming convention, nothing else."""
    return (name or "").endswith("-tfstate")


def enumerate_live_arns(region_primary="us-east-2", region_edge="us-east-1"):
    """Enumerate live in-boundary resource ARNs via the AWS CLI (boto3 is not a
    build dependency), scoped to SYSTEM_PREFIX. Returns a set of ARNs. Raises on
    CLI failure so a broken enumeration fails the gate closed rather than
    silently reporting 'complete'."""
    def cli(args):
        out = subprocess.run(["aws", *args, "--output", "json"],
                             capture_output=True, text=True)
        if out.returncode != 0:
            raise RuntimeError(f"aws {' '.join(args)} failed: {out.stderr.strip()}")
        return json.loads(out.stdout or "null")

    def in_boundary(name):
        return SYSTEM_PREFIX in (name or "").lower()

    arns = set()
    # Lambda (primary region)
    for fn in (cli(["lambda", "list-functions", "--region", region_primary]) or {}).get("Functions", []):
        if in_boundary(fn["FunctionName"]):
            arns.add(fn["FunctionArn"])
    # API Gateway v2 — match the ARN form the inventory carries (Terraform's
    # aws_apigatewayv2_api.arn): arn:aws:apigateway:REGION::/apis/ID
    for api in (cli(["apigatewayv2", "get-apis", "--region", region_primary]) or {}).get("Items", []):
        if in_boundary(api.get("Name")):
            arns.add(f"arn:aws:apigateway:{region_primary}::/apis/{api['ApiId']}")
    # Secrets Manager
    for s in (cli(["secretsmanager", "list-secrets", "--region", region_primary]) or {}).get("SecretList", []):
        if in_boundary(s["Name"]):
            arns.add(s["ARN"])
    # KMS: only customer-managed keys carrying a system-named alias. AWS-managed
    # keys and unaliased/unrelated customer keys are out of boundary.
    sys_key_ids = set()
    for a in (cli(["kms", "list-aliases", "--region", region_primary]) or {}).get("Aliases", []):
        if in_boundary(a.get("AliasName")) and a.get("TargetKeyId"):
            sys_key_ids.add(a["TargetKeyId"])
    for kid in sys_key_ids:
        meta = (cli(["kms", "describe-key", "--key-id", kid, "--region", region_primary]) or {}).get("KeyMetadata", {})
        if meta.get("KeyManager") == "CUSTOMER" and meta.get("Arn"):
            arns.add(meta["Arn"])
    # S3 (global) — the system bucket(s). The Terraform remote-state bucket
    # (<prefix>-tfstate) is excluded: it is management-plane infrastructure that
    # stores this stack's OWN state, like the bootstrap identity plane, and is
    # provisioned and verified by the bootstrap stack rather than the per-deploy
    # inventory. Excluding it keeps the state backend from reading as an
    # un-inventoried system resource; any other system-named bucket (actual
    # system storage) is still swept, so deny-by-default holds.
    for b in (cli(["s3api", "list-buckets"]) or {}).get("Buckets", []):
        if in_boundary(b["Name"]) and not is_state_backend_bucket(b["Name"]):
            arns.add(f"arn:aws:s3:::{b['Name']}")
    # CloudWatch log groups (primary region)
    for lg in (cli(["logs", "describe-log-groups", "--region", region_primary]) or {}).get("logGroups", []):
        if in_boundary(lg["logGroupName"]):
            arns.add(lg["arn"].rstrip(":*"))
    # IAM users (global): every user in the account is in the boundary, whatever
    # its name, so a user created outside Terraform fails the gate.
    for u in (cli(["iam", "list-users"]) or {}).get("Users", []):
        arns.add(u["Arn"])
    return arns


def check_a_completeness(inventory, live_arns):
    """Every live ARN must appear as a native_id in the inventory."""
    have = {arn_key(nid) for nid in inventory_native_ids(inventory)}
    # The message goes to a public Actions log: name the resource, not the account.
    return [f"(a) live resource not in inventory: {_redact.redact_text(arn)}"
            for arn in sorted(live_arns) if arn_key(arn) not in have]


# ----------------------------------------------------------------------------
# (i) classification-tag reconciliation — live AWS resource tags must equal the
# inventory's projected classification (attributes.classification). The build-time
# OPA gate (PR-D Part 1) enforces tag *presence*; this enforces tag *values*
# against the single source of truth, fail closed, verified against live cloud
# state. Only per-deploy resources that carry our classification tags live are
# reconciled; bootstrap/global resources not tagged by the per-deploy stack
# (CloudFront, ACM, IAM — the latter outside the tagging API) are out of scope.
# ----------------------------------------------------------------------------

# inventory classification key -> live AWS tag key.
CLASSIFICATION_TAG_MAP = {
    "data_sensitivity": "DataSensitivity",
    "mission_criticality": "MissionCriticality",
    "internet_reachable": "InternetReachable",
    "agency_scope": "AgencyScope",
    "exposure_intent": "ExposureIntent",
    "owner": "OwnerRole",
    "archetype": "Archetype",
}


def enumerate_live_tags(region_primary="us-east-2", region_edge="us-east-1"):
    """Live resource tags via the Resource Groups Tagging API, across both the
    primary region and the edge region (the DNSSEC KSK lives in us-east-1).
    Returns {arn: {tag_key: value}}. Raises on CLI failure so a broken
    enumeration fails the gate closed rather than silently reporting 'no drift'."""
    tags = {}
    for region in (region_primary, region_edge):
        token = None
        while True:
            args = ["resourcegroupstaggingapi", "get-resources",
                    "--region", region, "--output", "json"]
            if token:
                args += ["--pagination-token", token]
            out = subprocess.run(["aws", *args], capture_output=True, text=True)
            if out.returncode != 0:
                raise RuntimeError(f"aws {' '.join(args)} failed: {out.stderr.strip()}")
            resp = json.loads(out.stdout or "null") or {}
            for r in resp.get("ResourceTagMappingList", []):
                arn = r.get("ResourceARN")
                if arn:
                    tags[arn] = {t["Key"]: t["Value"] for t in r.get("Tags", [])}
            token = resp.get("PaginationToken")
            if not token:
                break
    return tags


def _match_live_tags(native_id, live_tags):
    """Find the live tag set for a component's native_id.

    Exact match on the normalized ARN key. This was a prefix match, which could
    return a DIFFERENT resource's tags for a component whose ARN happened to be a
    prefix of another's — reconciling the inventory against the wrong live thing.
    """
    target = arn_key(native_id)
    if not target:
        return None
    for arn, t in live_tags.items():
        if arn_key(arn) == target:
            return t
    return None


def check_i_classification_tags(inventory, live_tags):
    """Every reconciled resource's live classification tags must equal the
    inventory's projected classification. Fail closed on any drift."""
    violations = []
    our_tag_keys = set(CLASSIFICATION_TAG_MAP.values())
    for c in inventory.get("components", []):
        cls = (c.get("attributes") or {}).get("classification")
        nid = c.get("native_id")
        if not cls or not nid:
            continue
        live = _match_live_tags(nid, live_tags)
        if live is None or not (our_tag_keys & set(live)):
            # Not a live resource we tag (bootstrap/global/non-cloud) — out of
            # scope for value reconciliation; presence is a separate concern.
            continue
        cid = c.get("component_id")
        for inv_key, tag_key in CLASSIFICATION_TAG_MAP.items():
            want = cls.get(inv_key)
            want = ("true" if want else "false") if inv_key == "internet_reachable" else str(want)
            got = live.get(tag_key)
            if got != want:
                violations.append(
                    f"(i) {cid}: live tag {tag_key}={got!r} != inventory {inv_key}={want!r}")
    return violations


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", default=str(INVENTORY),
                    help="the collected inventory ({components: [...]}); the evidence refresh, which collects none, "
                         "passes the verified published signal")
    ap.add_argument("--live", action="store_true", help="enumerate live AWS for invariants (a) and (i) (CI)")
    ap.add_argument("--live-fixture", default=None, help="JSON array of live ARNs (tests)")
    ap.add_argument("--live-tags-fixture", default=None, help="JSON object {arn: {tag: value}} of live resource tags (tests)")
    ap.add_argument("--handoff", default=str(HANDOFF), help="where to record what held, for the package gate")
    args = ap.parse_args(argv)
    gates = _gates.load_gate_modes(default=GATE_MODES)

    live_arns = None
    live_tags = None
    if args.live_fixture:
        live_arns = set(load_json(args.live_fixture))
    elif args.live:
        live_arns = enumerate_live_arns()
    if args.live_tags_fixture:
        live_tags = load_json(args.live_tags_fixture)
    elif args.live:
        # Rollout-safe: if the deploy role has not yet been granted
        # tag:GetResources, skip invariant (i) with a loud warning rather than
        # failing the whole gate closed. Any OTHER enumeration error still fails
        # closed (a broken read must never read as "no drift"). Once the
        # permission is provisioned, (i) activates automatically.
        try:
            live_tags = enumerate_live_tags()
        except RuntimeError as e:
            msg = str(e)
            if "AccessDenied" in msg or "not authorized" in msg.lower():
                # A denied read is a detection failure (G7). Its mode is governed:
                # block stops here; detect-and-recover publishes it and skips (i).
                note = "tag:GetResources not permitted; invariant (i) could not be checked"
                if _gates.blocks(gates, "reconcile.i.unreadable"):
                    print(f"::error::reconcile: {note}", file=sys.stderr)
                    return 1
                _gates.record_event(gates, "reconcile.i.unreadable", note)
                live_tags = None
            else:
                raise

    violations = []
    if live_arns is not None or live_tags is not None:
        try:
            inventory = load_json(args.inventory)
        except FileNotFoundError as e:
            print(f"reconcile: missing artifact: {e}", file=sys.stderr)
            return 2
        if live_arns is not None:
            violations += check_a_completeness(inventory, live_arns)
        if live_tags is not None:
            violations += check_i_classification_tags(inventory, live_tags)

    violations = governed(violations, gates)
    if violations:
        return fail(violations)
    held = {"a"} if live_arns is not None else set()
    held |= {"i"} if live_tags is not None else set()
    deferred = {"a", "i"} - held
    write_handoff(args.handoff, "system", held, deferred)
    print("reconciliation (system) OK — invariants " + (",".join(sorted(held)) or "none")
          + " hold against live AWS" + (f" ({','.join(sorted(deferred))} deferred)" if deferred else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
