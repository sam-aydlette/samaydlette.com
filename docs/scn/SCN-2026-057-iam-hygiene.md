# SCN-2026-057 — Significant Change Notification & Security Impact Analysis
## Account password policy and a read-only IAM group

| | |
| --- | --- |
| **SCN ID** | SCN-2026-057 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-29, verified.** |
| **Date initiated** | 2026-06-23 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #142, #172 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-23 to 2026-06-29, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Changes the account's password policy and adds an IAM group with read access to the account. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** An account password policy (length 14, all character classes, 90-day maximum age, 24 reused passwords refused) and a reusable read-only group: AWS ReadOnlyAccess plus an explicit deny on reading secret values and on kms:Decrypt. No users are declared in code.
- **Reason:** Account IAM hygiene from the 2026-06-22 Prowler triage.
- **Related:** POAM-025 (DEC-025); Prowler triage 2026-06-22.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** Members of the read-only group can list everything in the account; secret values and decryption are denied.

## 4. Verification and closure

Verified 2026-12-18:

1. The password policy's minimum length is at least 14 (checked live).
2. The read-only group exists (checked live).
