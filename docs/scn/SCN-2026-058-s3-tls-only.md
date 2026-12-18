# SCN-2026-058 — Significant Change Notification & Security Impact Analysis
## S3 bucket policies refuse requests without TLS

| | |
| --- | --- |
| **SCN ID** | SCN-2026-058 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-26, verified.** |
| **Date initiated** | 2026-06-26 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #154 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-26, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds a deny to both managed bucket policies. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The website and log bucket policies deny every S3 action when aws:SecureTransport is false.
- **Reason:** Close the s3_bucket_secure_transport_policy finding on both buckets.
- **Related:** SC-8, SC-13.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None; every legitimate path already used TLS.

## 4. Verification and closure

Verified 2026-12-18:

1. Both bucket policies carry the aws:SecureTransport deny (checked live).
