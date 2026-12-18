# SCN-2026-062 — Significant Change Notification & Security Impact Analysis
## Terraform state moves to a remote, encrypted S3 backend

| | |
| --- | --- |
| **SCN ID** | SCN-2026-062 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-30, verified.** |
| **Date initiated** | 2026-06-30 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #187, #189 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-30, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Moves where the system's Terraform state is stored, with a new bucket, key, lock table and deploy-role rights. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** State lives in a versioned, KMS-encrypted, public-access-blocked bucket with a TLS-only policy, locked through a DynamoDB table. The deploy role may read and write the one state key and the lock table, and use the state key's KMS key.
- **Reason:** State was rebuilt from live AWS on every run, which was slow and fragile.
- **Related:** Task 16.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** State holds resource attributes; it is encrypted, versioned and reachable only by the roles granted it.

## 4. Verification and closure

Verified 2026-12-18:

1. The state bucket is versioned (checked live).
2. Its default encryption is KMS (the published inventory, built from Terraform state).
