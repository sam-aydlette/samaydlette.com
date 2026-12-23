# SCN-2026-086 — Significant Change Notification & Security Impact Analysis
## Publish the Minimum Assessment Scope

| | |
| --- | --- |
| **SCN ID** | SCN-2026-086 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Adds a signed certification-data file, lists four external services the
pipeline and the app already used but the inventory left out, and changes the
system's categorization from Low, Moderate, Low to Moderate, Moderate, Low. No
rule status changes.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party: the four services were already in use;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** scripts/package/build-mas.py builds
  /.well-known/minimum-assessment-scope.json (signed) and .md on every full
  deploy, from that deploy's inventory, the boundary classification,
  data/minimum-assessment-scope.json and data/third-party-components.json. It
  states what counts as customer data, what is in the offering and why, a security category for each resource
  and data flow, what each data store and log holds, and four fields for each
  third-party resource. The inventory gains FIRST EPSS, the Grype database,
  jsDelivr and Google Cloud Storage. The boundary classification gains 35 flows.
- **Reason:** MAS-CSO-IIR, MAS-CSO-FLO, MAS-CSO-MDI and MAS-CSO-TPR ask for
  this, and nothing published it.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Published content:** one new signed file and its markdown copy; four more
  components in the inventory; more flows on the boundary map.
- **Decided by the operator (2026-12-23):** what counts as customer data and
  metadata, with the app's data standing in for federal data; the four reasons a
  resource can be in scope; build and check tools and the domain registration in
  scope; and the system's categorization, now Moderate for confidentiality,
  Moderate for integrity and Low for availability (it was Low, Moderate, Low).
  The high-water mark, impact level and class do not change.
- **Still drafts, published with that label:** the metadata and retention
  entries, the exclusions, and all 12 third-party records. They earn no credit
  until the operator decides them.
- **Privacy:** the threshold analysis said the system holds no personal data.
  A corrected draft names app users' email addresses and the IP addresses in
  access logs, and awaits the operator.
- **New failure mode:** a component, flow or store with no entry stops the
  deploy after apply and before publishing. A test over the Terraform is meant
  to catch it in the pull request first.

### Verification plan (post-implementation)

1. The deploy publishes minimum-assessment-scope.json, .bundle and .md, and
   `verify-published` passes.
2. Its information_resources match the components in that deploy's
   ksi-signal.json.
3. Every resource and flow has a security category, and every store has a
   metadata entry.
4. The third-party records show as drafts until the operator decides them.
5. The boundary map on the Trust Center shows the new flows and reads well.
