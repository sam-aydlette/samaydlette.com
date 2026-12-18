# SCN-2026-054 — Significant Change Notification & Security Impact Analysis
## DNSSEC signs the hosted zone

| | |
| --- | --- |
| **SCN ID** | SCN-2026-054 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-18, verified.** |
| **Date initiated** | 2026-06-18 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #118, #121 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-18, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds a key-signing key in KMS (us-east-1), turns on zone signing, and grants the deploy role scoped DNSSEC and KMS actions. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** Route 53 signs the zone with a customer-managed ECC P-256 key-signing key whose policy lets only the Route 53 DNSSEC service use it. Publishing the DS record at the registrar is an operator step.
- **Reason:** Let resolvers authenticate the domain's DNS answers (SC-20, SC-21).
- **Related:** D-3 (external review).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; zone signing without the DS record has no resolution impact.

## 4. Verification and closure

Verified 2026-12-18:

1. Route 53 reports the zone's DNSSEC status as SIGNING (checked live).
