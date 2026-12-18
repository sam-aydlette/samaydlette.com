# SCN-2026-053 — Significant Change Notification & Security Impact Analysis
## The runtime KSI signal is signed with a KMS key

| | |
| --- | --- |
| **SCN ID** | SCN-2026-053 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-17, verified.** |
| **Date initiated** | 2026-06-17 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #115, #116 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-17, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds an asymmetric signing key and grants the runtime Lambda's role kms:Sign and kms:GetPublicKey on it. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** A new ECC P-256 signing key signs the daily runtime signal; the public key is published beside it. The runtime Lambda's role may sign with that key only.
- **Reason:** Remediate POAM-002: consumers trusted the runtime signal's URL rather than a signature.
- **Related:** POAM-002 (DEC-002).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** A key-policy gap (any principal granted kms:Sign through IAM could sign) was closed later by SCN-2026-047.

## 4. Verification and closure

Verified 2026-12-18:

1. The runtime signal published on 2026-12-18 verifies against the published public key, which matches the live key (checked for SCN-2026-047).
