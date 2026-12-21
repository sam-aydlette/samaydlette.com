# Resource Tagging Standard

Every information resource in this system carries a small, governed set of
classification tags at the asset level. The tags are operator-facing and
intentionally few; the machine-readable risk inputs the pipeline needs — the
criticality tier and number of agencies the impact rating reads, and the VER
internet-reachability axis (IRV) — are **derived** from these tags rather than
tagged directly. This keeps the inputs auditable (a tag carries a
clear chain of thought) and keeps a single source of truth.

This standard is the asset-metadata layer the VDR impact rating
reads (see `scripts/package/build-vdr-report.py` and the governed
`infrastructure/schemas/vdr-pain-config.json`). It is **not** itself a FedRAMP
requirement; it is a method for assigning the asset half of the PAIN score
systematically. The remediation-deadline numbers it ultimately selects are
fixed by FedRAMP (VDR-TFR-PVR); nothing here calibrates them.

## The six axes

| Tag | Axis | Allowed values | Derives |
|-----|------|----------------|---------|
| `data_sensitivity`    | privacy / confidentiality       | `public`, `internal`, `pii`, `cui` | the **critical** floor for `pii` and `cui` + reconciles with the FIPS-199 confidentiality category |
| `mission_criticality` | integrity + availability        | `low`, `moderate`, `high`, `critical` | the **criticality tier** of the combining table |
| `internet_reachable`  | reachability                    | `true`, `false`                    | **IRV** (VER-EVA-EIR) |
| `agency_scope`        | blast radius                    | `none`, `single`, `multi`          | the **number of agencies** of the scale mapping (none, one, many) |
| `owner`               | accountability                  | governed role label                | operational; routing of remediation |
| `archetype`           | role lens (optional, auditable) | see catalog below                  | the chain-of-thought label only; never scored directly |

### Allowed-value notes

- **`data_sensitivity`.** This system holds **no CUI**. It holds **PII in one
  place**: the Silk Reeling user pool stores each user's email address, which is
  PII under OMB's definition (NIST SP 800-122 §2.1 lists email address). Its users
  are the operator's own test accounts, standing in for agency users; email only,
  low confidentiality impact (SP 800-122 §3.3). The ISSO declared the pool `pii`
  on 2026-12-15. Every other value is `public` (public web content, software
  packages, public DNS, the private site bucket, low-sensitivity operational
  logs) or `internal` (credentials, IAM authorization material, the audit trail
  — the moderate-confidentiality assets). `data_sensitivity` is **derived** from
  the component's FIPS-199 confidentiality category in the canonical inventory
  (`not-applicable/low → public`, `moderate → internal`, `high → cui`), so the
  two cannot drift; a declared data class (`DATA_SENSITIVITY_OVERRIDES` in
  `scripts/system/collect-inventory.py`, today only the pool) is the one exception.
- **`mission_criticality`** is the high-water mark of the integrity and
  availability requirements, read on the method's four tiers: FIPS-199 `high`
  derives `critical`, and `high` is set only by declaration (operator decision,
  2026-12-15). A component holding `pii` or `cui` is rated `critical` whatever
  its tier. This system's high-water mark is `moderate` (driven by integrity —
  defacement is the worst realistic outcome); availability is genuinely low
  everywhere (a personal site tolerates downtime within its declared RTO).
  Criticality is to the system, so the rating also applies a blast-radius
  floor: a component is at least as critical as every component it can act on,
  read from the inventory's holders through every step (REQ-PAI-8, operator
  decision, 2026-12-15). Being acted on raises nothing. A declared tier can sit
  above the floor, never below it, and each rating names the components that
  raised its tier. `CriticalityJudgedBy` names who judged the tier; a component
  the floor raises with no such declaration is queued.
- **`agency_scope`** is **simulated `multi`** for every resource. This is a
  single-operator proof of concept with **no federal data and no agency
  sponsor**: no agency uses it. So that the demonstration exercises the
  scale's multi-agency levels, findings are rated as if the offering served
  several agencies (operator decision, 2026-12-15). Wherever the value is published it
  is labelled simulated; it is never a claim of agency customers.
- **`exposure_intent`** (tag `ExposureIntent`) is the method's Figure 6
  declaration of how the internet is meant to reach a component: `public-edge`
  (internet traffic lands here: CloudFront, the Silk Reeling API, the Cognito
  hosted sign-in, the public DNS zone), `public-backed` (no path of its own,
  reached only through a front door: the site bucket through CloudFront, the app
  Lambda through the API) or `internal` (everything else). Public components
  also carry a one-sentence `ExposureRationale`. The inventory derives the intent
  from type and reachability (`exposure_intent` in `scripts/system/collect-inventory.py`),
  and reconcile invariant (i) checks the live tag against it.
- **`owner`** is a governed **role** label (e.g. `platform-operator`), never a
  personal identifier. One operator owns everything today; the role label keeps
  the record accurate and public-safe if that ever changes.
- **`DataClassifiedBy`** and **`CriticalityJudgedBy`** record who set
  `data_sensitivity` and who judged `mission_criticality`: governed role labels,
  `isso` on every resource (operator, 2026-12-15). They are provenance, not axes;
  the vulnerability method reads them and publishes a missing value as "not
  recorded".

## Archetype catalog (role lens)

The archetype is the auditable label for *why* a resource carries the
criticality it does. It is classified by role/usage, not by intrinsic kind — the
control-plane lens first (anything that holds credentials, actuates config, or
secures the estate is classified by that function), then by the data it holds.
Only the archetypes this estate actually contains are listed; the full memo
catalog is deliberately not imported.

| Archetype | Lens | Members here |
|-----------|------|--------------|
| `public-edge`         | data    | CloudFront, the public API Gateway, public HTML, public DNS, ACM |
| `app-tier`            | data    | the Silk Reeling app Lambda, its software dependencies |
| `identity-secrets`    | control | Cognito user pool, Secrets Manager, KMS keys, IAM roles/policies, the GitHub OIDC provider, the operators group |
| `security-tooling`    | control | the internal compliance Lambda, audit/log stores |
| `internal-tooling`    | data    | private object storage, the EventBridge schedule, read-only external services |
| `platform-foundation` | control | DNS, TLS certificates (reachability/foundation, metadata only), the Terraform state bucket and lock table |

## Source of truth and enforcement

The **live AWS resource tag is authoritative.** The canonical inventory
(`scripts/system/collect-inventory.py`) projects each resource's classification onto its
component (`attributes.classification`), so every derived risk input traces back
to the tag. A future build-time gate (PR-D) applies these keys as real AWS
resource tags on every taggable resource, fails the build if any required key is
missing, and reconciles the live tags against this projected classification so a
tag cannot drift from reality — the same fail-closed pattern the reconciliation
gate already uses for live-resource completeness.

### Fail-safe

Missing or unknown classification **must not** lower risk. An untagged or
unknown-type resource resolves to the conservative default
(`data_sensitivity: cui`, `mission_criticality: critical`, `internet_reachable:
true`, `agency_scope: multi`) so it scores loudly and surfaces itself for
classification rather than hiding. Silence never makes a resource look safer
than it is.

## Review cadence

Annually with the security review, and after any Transformative change that adds
a resource type or changes a resource's reachability, data sensitivity, or
criticality.
