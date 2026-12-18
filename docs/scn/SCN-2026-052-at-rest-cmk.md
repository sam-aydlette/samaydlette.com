# SCN-2026-052 — Significant Change Notification & Security Impact Analysis
## Customer-managed keys encrypt every Lambda environment and log group

| | |
| --- | --- |
| **SCN ID** | SCN-2026-052 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-17, verified.** |
| **Date initiated** | 2026-06-16 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #108, #112, #113 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-16 to 2026-06-17, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Changes how data at rest is encrypted and grants the deploy role and services use of the new keys. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** A new customer-managed KMS key, with rotation on, encrypts the compliance Lambda's environment and log groups; the Silk Reeling Lambda environment and its log group use the app's existing key. The deploy role gained alias-scoped rights to encrypt Lambda environments and manage the two log groups; the Lambda role gained kms:Decrypt on the new key only.
- **Reason:** Remediate POAM-011 and POAM-018: Lambda environments and log groups were on AWS-owned default encryption.
- **Related:** POAM-011, POAM-018 (DEC-011, DEC-018).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; key policies scope the CloudWatch Logs grants by encryption context to the named log groups.

## 4. Verification and closure

Verified 2026-12-18:

1. The compliance Lambda's environment is encrypted with a customer-managed key (checked live).
2. Every log group in Terraform sets a customer-managed key and 365-day retention, and the 2026-12-18 deploy plan, which refreshes each against live AWS, changed none of them.
