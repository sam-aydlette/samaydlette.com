# SCN-2026-061 — Significant Change Notification & Security Impact Analysis
## The OPA policy bundle is signed, and artifacts carry provenance attestations

| | |
| --- | --- |
| **SCN ID** | SCN-2026-061 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-30, verified.** |
| **Date initiated** | 2026-06-29 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #183, #184, #185 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-29 to 2026-06-30, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds signing and provenance to the evidence chain the deploy publishes. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The compiled OPA bundle the runtime evaluates is signed keyless and verified fail-closed before publishing. Each core artifact carries a DSSE-signed SLSA v1 provenance attestation binding it to the inventory, its generator and the commit, readable without cosign.
- **Reason:** The compiled policy and the artifacts' origin were trusted implicitly.
- **Related:** Supply-chain slices S1 to S3.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new.

## 4. Verification and closure

Verified 2026-12-18:

1. The signed OPA bundle and the provenance attestations are served, and verify-published passed on 2026-12-18.
