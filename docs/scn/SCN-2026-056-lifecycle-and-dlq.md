# SCN-2026-056 — Significant Change Notification & Security Impact Analysis
## Website bucket lifecycle and a dead-letter queue for the compliance Lambda

| | |
| --- | --- |
| **SCN ID** | SCN-2026-056 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-18, verified.** |
| **Date initiated** | 2026-06-18 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #128 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-18, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds an SQS queue the Lambda role may write to, a bucket lifecycle, and deploy-role rights for both. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The website bucket expires non-current versions after 90 days and aborts incomplete uploads after 7; live versions never expire. A failed asynchronous run of the compliance Lambda goes to an encrypted SQS dead-letter queue with 14-day retention.
- **Reason:** Remediate POAM-006 and POAM-013.
- **Related:** POAM-006, POAM-013 (DEC-006, DEC-013).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; the Lambda role's SQS right is scoped to the one queue.

## 4. Verification and closure

Verified 2026-12-18:

1. The compliance Lambda has a dead-letter target (checked live).
2. The lifecycle is in Terraform and the 2026-12-18 deploy refresh changed nothing on it.
