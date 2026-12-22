#!/usr/bin/env python3
# =============================================================================
# DEPLOY-TIME KSI SIGNAL EMITTER (package layer)
# =============================================================================
# Produces ksi-signal.json — a FedRAMP 20x-style KSI validation signal extended
# with normalized component identifiers, as proposed in
# https://samaydlette.com/pages/article-27.html.
#
# Inputs (joined into one signal):
#   - build/system/inventory-components.json → the components scripts/system/collect-inventory.py
#                                              collected (system layer)
#   - validations.json                  → OPA results from scripts/system/terraform-plan.sh
#   - ../infrastructure/schemas/ksi-catalog.json → the KSIs in scope
#   - ../data/system-profile.json        → the categorization
#   - GITHUB_* env vars                 → SLSA-style build provenance (when in CI)
#
# Output:
#   - ksi-signal.json — conforms to schemas/ksi-signal.schema.json
#
# Run from the infrastructure/ directory, after collect-inventory.py:
#   python3 ../scripts/package/build-ksi-signal.py [--inventory PATH]
# =============================================================================

import importlib.util
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Shared generator helpers. The insert is __file__-relative, so this script stays
# runnable standalone from any working directory (see scripts/lib/_common.py).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from _common import fedramp_id  # noqa: E402
import _ksi_methods  # noqa: E402
import _redact  # noqa: E402

# The collector's vocabulary: the Terraform-type normalization that joins OPA
# results to components, and the CSP the component IDs are scoped to. Read from
# the collector so the two can never disagree.
_spec = importlib.util.spec_from_file_location(
    "collect_inventory", Path(__file__).resolve().parent.parent / "system" / "collect-inventory.py")
assert _spec and _spec.loader
_inventory = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_inventory)
TYPE_BY_TF_TYPE = _inventory.TYPE_BY_TF_TYPE
CSP = _inventory.CSP
INVENTORY = _inventory.OUTPUT

SIGNAL_VERSION = "1.0.0"
SYSTEM_ID = "urn:samaydlette:website-prod"

# =============================================================================
# VALIDATION JOINER
# =============================================================================


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PROFILE = REPO_ROOT / "data" / "system-profile.json"


def build_validations(validations_doc, components):
    """Convert OPA results into schema-conformant validations[].

    Each result names the components it evaluated via component_refs. That join
    field is the entire point of the article-27 proposal: the validation result
    is no longer a per-system black box but composes across CSPs because every
    consumer can match on component_refs.
    """
    component_ids = {c["component_id"] for c in components}
    by_html_path = {
        c["attributes"]["path"]: c["component_id"]
        for c in components
        if c["type"] == "html_artifact"
    }
    by_cloud_name = {}
    for c in components:
        if c["type"] in {"object_store", "cdn_distribution", "function"}:
            tf_name = c.get("attributes", {}).get("tf_name")
            if tf_name:
                by_cloud_name[(c["type"], tf_name)] = c["component_id"]

    validations = []
    skipped = 0
    for idx, result in enumerate(validations_doc.get("results") or []):
        kind = result.get("kind")
        compliant = result.get("compliant")
        violations = result.get("violations") or []
        policy_version = result.get("policy_version") or "unknown"
        refs = []

        if kind == "infrastructure":
            tf_type = result.get("resource_type")
            tf_name = result.get("resource_name")
            normalized = TYPE_BY_TF_TYPE.get(tf_type)
            if normalized:
                cid = by_cloud_name.get((normalized, tf_name))
                if cid:
                    refs = [cid]
            # Resources outside the schema's component vocabulary (IAM, log
            # groups, attribute-only resources) are intentionally skipped.
            if not refs:
                skipped += 1
                continue
        elif kind == "accessibility":
            file_path = result.get("file_path") or ""
            # file_path is relative to the directory terraform-plan.sh ran in
            # (infrastructure/), pointing at ../website/<rel>. Normalize.
            normalized_path = file_path.split("website/", 1)[-1] if "website/" in file_path else file_path
            cid = by_html_path.get(normalized_path)
            if cid:
                refs = [cid]
            if not refs:
                skipped += 1
                continue
        else:
            skipped += 1
            continue

        # Sanity: refs must exist in this signal's components.
        refs = [r for r in refs if r in component_ids]
        if not refs:
            skipped += 1
            continue

        # result is derived from violations, not from the OPA `compliant` flag
        # alone: a "pass" with a non-empty violations[] is internally
        # contradictory (the schema documents violations as findings "when
        # result is 'fail'"). If the policy reported any violation for the
        # referenced components, the validation fails regardless of how
        # `compliant` was computed upstream. This makes the signal fail-safe
        # against an OPA/terraform-plan.sh mismatch rather than masking it.
        result = "pass" if (compliant and not violations) else "fail"
        validations.append({
            "validation_id": f"v-{idx:04d}",
            "policy": {
                "id": "terraform.compliance",
                "version": policy_version,
            },
            "result": result,
            "component_refs": refs,
            "violations": violations,
        })

    if skipped:
        print(f"info: skipped {skipped} OPA results that did not map to schema component types", file=sys.stderr)
    return validations


# KSI family (the middle token of KSI-XXX-YYY) → the inventory component types
# in that family's domain. It fills only evidence.component_refs; it never
# decides a status. `None` means the whole inventory (policy & inventory KSIs);
# the empty set means no component evidence (documentation-only families such
# as cybersecurity education).
KSI_FAMILY_EVIDENCE_TYPES = {
    "CED": set(),  # education/training — evidenced by docs, not components
    "CMT": {"function", "object_store", "cdn_distribution"},
    "CNA": {"object_store", "cdn_distribution", "function", "api_gateway",
            "dns_zone", "tls_certificate", "secrets_manager", "identity_provider", "kms_key"},
    "IAM": {"iam_role", "iam_policy", "iam_group", "iam_user", "oidc_provider", "identity_provider", "secrets_manager"},
    "INR": {"log_group", "function", "notification_topic", "metric_alarm"},
    "MLA": {"log_group", "function", "cdn_distribution", "notification_topic", "metric_alarm", "message_queue"},
    "PIY": None,  # policy & inventory — whole inventory is the evidence
    "RPL": {"object_store"},
    "SCR": {"npm_package", "pypi_package", "external_service"},
    "SVC": {"object_store", "cdn_distribution", "function", "kms_key",
            "tls_certificate", "api_gateway", "secrets_manager", "event_schedule"},
}


def _types_match(rule, tf_type):
    """policies/compliance/ksi.rego types_match: `*` matches any type."""
    types = rule.get("resource_types") or []
    return "*" in types or tf_type in types


def build_ksi_statuses(catalog, components, validations, rules=None):
    """Emit a per-KSI block for every in-scope (Moderate) indicator in the
    catalog: this deploy's gate result for the KSI, not its compliance status.
    The compliance status is the SDR's keySecurityIndicators.

    A KSI's checks are the OPA rules whose custom.ksi_ids name it, attributed
    as policies/compliance/ksi.rego attributes them at the plan stage: a rule
    (not runtime_only) covers a validation when the validation evaluated a
    resource of a type in the rule's custom.resource_types (`*` any), and
    fails there when it reported a violation on that resource. Status:
    `fail` if an attributed check failed, `pass` if attributed checks ran and
    none failed, `not-evaluated` if no attributed check ran.

    `rules` is the output of _ksi_methods.rule_annotations (read with `opa
    inspect`); tests inject it. With no validations there is nothing to
    attribute, so the rules are not read."""
    if rules is None:
        rules = _ksi_methods.rule_annotations() if validations else []
    plan_rules = [r for r in rules if not r.get("runtime_only")]
    # One validation at a time, so each observation keeps its validation_id.
    observed = [(v["validation_id"],
                 _ksi_methods.gate_observations({"components": components, "validations": [v]}, "plan"))
                for v in validations]

    by_type = {}
    for c in components:
        by_type.setdefault(c.get("type"), []).append(c.get("component_id"))
    all_ids = [c.get("component_id") for c in components]

    ksis = []
    for family_code, family in sorted((catalog.get("KSI") or {}).items()):
        evidence_types = KSI_FAMILY_EVIDENCE_TYPES.get(family_code, None)
        for ind in family.get("indicators", []) or []:
            if not (ind.get("impact") or {}).get("moderate"):
                continue  # out of scope for a Moderate system
            if evidence_types is None:
                comp_refs = list(all_ids)
            else:
                comp_refs = [cid for t in evidence_types for cid in by_type.get(t, [])]
            ksi_rules = [r for r in plan_rules if ind["id"] in (r.get("ksi_ids") or [])]
            attributed, failed = [], []
            for vid, obs in observed:
                hits = [(r, o) for r in ksi_rules for o in obs if _types_match(r, o["tf_type"])]
                if not hits:
                    continue
                attributed.append(vid)
                if any(r["id"] in o["violation_ids"] for r, o in hits):
                    failed.append(vid)
            if attributed:
                method = "policy-validation"
                status = "fail" if failed else "pass"
            else:
                status = "not-evaluated"
                # in inventory, or doc/training-based; no attributed check ran
                method = "inventory-attestation" if comp_refs else "documentation"
            ksis.append({
                "id": ind["id"],
                "name": ind.get("name"),
                "family": family_code,
                "status": status,
                "impact": "moderate",
                "method": method,
                "controls": [c.get("control_id") for c in ind.get("controls", []) or []],
                "evidence": {
                    "validation_ids": attributed,
                    "failed_validation_ids": failed,
                    "component_refs": comp_refs,
                },
            })
    return ksis


# =============================================================================
# PROVENANCE
# =============================================================================


def build_provenance():
    """Read GITHUB_* env vars when running in Actions; fall back to local."""
    repo = os.environ.get("GITHUB_REPOSITORY")
    # GITHUB_WORKFLOW_REF is the fully-qualified workflow reference
    # (OWNER/REPO/.github/workflows/FILE@REF) and is exactly the Fulcio
    # certificate SAN. GITHUB_WORKFLOW (the display name, with spaces) is NOT a
    # valid SAN, so builder.id must be built from WORKFLOW_REF.
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF")
    # In a called workflow, GITHUB_WORKFLOW_REF names the caller, while the
    # certificate names the called file. That job says who signs.
    signer = os.environ.get("SIGNER_IDENTITY")
    if signer:
        workflow_ref = signer.removeprefix("https://github.com/")
    run_id = os.environ.get("GITHUB_RUN_ID")
    sha = os.environ.get("GITHUB_SHA")
    ref = os.environ.get("GITHUB_REF")

    if repo and workflow_ref and sha:
        builder_id = f"https://github.com/{workflow_ref}"
        provenance = {
            "builder": {
                "id": builder_id,
                "run_id": run_id or "unknown",
                "version": "github-actions",
            },
            "source": {
                "repository": f"https://github.com/{repo}",
                "commit": sha,
                "ref": ref or "unknown",
            },
        }
        # When the CI deploy is going to sign this signal, pre-populate the
        # attestation reference *before* signing so the cosign signature
        # covers it. The bundle itself is published as a sidecar at this URL.
        # KSI_SIGN=1 is set by the CI step that runs cosign sign-blob; absent
        # locally so unsigned signals don't claim a bundle they don't have.
        if os.environ.get("KSI_SIGN") == "1":
            provenance["attestation"] = {
                "format": "sigstore-bundle",
                "url": "https://samaydlette.com/.well-known/ksi-signal.bundle",
                "verification": {
                    "tool": "cosign",
                    # Exact identity pin (no workflow wildcard): the bundle must be
                    # signed by THIS workflow at THIS ref, equal to builder.id. A
                    # `.+` here would accept a signature from any workflow in the repo.
                    "certificate_identity": builder_id,
                    "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
                },
            }
        return provenance

    # Local fallback. Try git for the commit; the rest is best-effort.
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        commit = "0000000"
    return {
        "builder": {
            "id": "local",
            "run_id": "local",
            "version": "local",
        },
        "source": {
            "repository": "https://github.com/sam-aydlette/samaydlette.com",
            "commit": commit,
            "ref": "local",
        },
    }




# =============================================================================
# MAIN
# =============================================================================


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Build the KSI signal from the collected inventory (package layer).")
    ap.add_argument("--inventory", default=str(INVENTORY))
    a = ap.parse_args(argv)
    cwd = Path.cwd()
    repo_root = cwd.parent
    validations_path = cwd / "validations.json"
    schema_id = "https://samaydlette.com/.well-known/ksi-signal.schema.json"
    output_path = cwd / "ksi-signal.json"

    try:
        components = json.loads(Path(a.inventory).read_text())["components"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SystemExit(f"error: collected inventory {a.inventory} unreadable ({exc}); run collect-inventory.py first") from exc
    system_profile = json.loads((repo_root / "data" / "system-profile.json").read_text())

    if validations_path.exists():
        validations_doc = json.loads(validations_path.read_text())
    else:
        print(f"warning: {validations_path} not found; emitting empty validations[]", file=sys.stderr)
        validations_doc = {"results": []}

    validations = build_validations(validations_doc, components)

    # Per-KSI block: maps every in-scope FedRAMP 20x KSI to this deploy's gate
    # result (pass / fail / not-evaluated) with the validations + components
    # behind it, so the SDR's named KSIs are traceable to results in this signal.
    catalog_path = repo_root / "infrastructure" / "schemas" / "ksi-catalog.json"
    ksis = []
    if catalog_path.exists():
        catalog = json.loads(catalog_path.read_text())
        ksis = build_ksi_statuses(catalog, components, validations)
    else:
        print(f"warning: {catalog_path} not found; emitting empty ksis[]", file=sys.stderr)

    signal = {
        "$schema": schema_id,
        "signal_version": SIGNAL_VERSION,
        "signal_id": str(uuid.uuid4()),
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),  # CDS-CSO-FID
        "emitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "emitter": "deploy",
        "csp": CSP,
        "system_id": SYSTEM_ID,
        "categorization": {
            "impact_level": system_profile["impact_level"],
            "fedramp_class": system_profile["fedramp_class"],
            "impact_level_canonical": system_profile["impact_level_canonical"],
            # Who approved the categorization; an unrecorded date is published as null (a gap).
            "categorization_approved_by": system_profile["categorization_approved_by"],
            "categorization_approved_on": system_profile["categorization_approved_on"],
            "fips_199": system_profile["fips_199"],
        },
        "provenance": build_provenance(),
        "components": components,
        "validations": validations,
        "ksis": ksis,
        "ownership": {
            "system_owner": "Sam Aydlette",
            "application_owner": "Sam Aydlette",
            "operator_contact": "https://www.linkedin.com/in/sa2/",
        },
        "disclosure": {
            "authorization_status": "self-attested-proof-of-concept",
            "fedramp_certified": False,
            "remarks": (
                "This system is not FedRAMP-certified. The artifacts published "
                "at /.well-known/ are self-attested by the operator and "
                "demonstrate an architectural pattern aligned with FedRAMP "
                "NTC-0009 (machine-readable authorization data, text-based "
                "equivalents, the five Balance Improvement Releases folding "
                "into default requirements). See "
                "https://samaydlette.com/trust/index.html for "
                "context and limitations."
            ),
            "related_artifacts": {
                "security_decision_record": "https://samaydlette.com/.well-known/security-decision-record.json",
                "vdr_report": "https://samaydlette.com/.well-known/vdr-report.json",
                "runtime_signal": "https://samaydlette.com/.well-known/ksi-signal-runtime.json",
                "boundary_diagram": "https://samaydlette.com/research/authorization-boundary.html",
            },
        },
    }

    # The account ID never leaves the build (scripts/lib/_redact.py): every ARN and
    # configuration value is published with ACCOUNT in its place, and the
    # publication gate fails the deploy on any twelve-digit number that remains.
    signal = _redact.redact(signal)
    output_path.write_text(json.dumps(signal, indent=2) + "\n")
    print(
        f"Wrote {output_path} "
        f"({len(components)} components, {len(validations)} validations, {len(ksis)} KSIs)"
    )



if __name__ == "__main__":
    main()
