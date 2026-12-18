# SCN-2026-055 — Significant Change Notification & Security Impact Analysis
## One-year log retention, API Gateway access logs and S3 server access logs

| | |
| --- | --- |
| **SCN ID** | SCN-2026-055 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-18, verified.** |
| **Date initiated** | 2026-06-18 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #122, #124, #125, #127 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-18, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds audit log sources, a log bucket and its policy, and widens the deploy role to manage them. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** Every log group keeps 365 days. The Silk Reeling API stage writes a JSON access-log line per request to a customer-key-encrypted log group. The website bucket writes server access logs to a new, private, versioned log bucket. The deploy role gained scoped log-delivery and log-bucket rights, including s3:Get* on that one bucket.
- **Reason:** Remediate POAM-005, POAM-017 and POAM-024: short retention and no API or bucket access logs.
- **Related:** POAM-005, POAM-017, POAM-024 (DEC-005, DEC-017, DEC-024).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** Account-level logs resource-policy actions cannot be scoped to a resource; recorded as a Checkov exception.

## 4. Verification and closure

Verified 2026-12-18:

1. The website bucket logs to the log bucket (checked live).
2. The API stage's access-log destination is the API log group (published inventory).
3. Every log group sets 365-day retention, unchanged by the 2026-12-18 deploy refresh.
