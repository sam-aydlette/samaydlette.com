# SCN-2026-063 — Significant Change Notification & Security Impact Analysis
## The VDR refreshes nightly on its own unattended role

| | |
| --- | --- |
| **SCN ID** | SCN-2026-063 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-08-25, verified.** |
| **Date initiated** | 2026-08-25 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #303 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-08-25, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Adds an unattended OIDC role with write access to published evidence, and removes the deploy's schedule. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** evidence-nightly.yml rebuilds and republishes the VDR twice a day with no reviewer, on a dedicated OIDC role that can write only listed object keys, invalidate CloudFront and make read-only calls. The deploy workflow lost its schedule, so every deploy is human-started and gated.
- **Reason:** Published vulnerability reporting must be under 24 hours old, and the gated deploy could not run unattended.
- **Related:** Reporting freshness.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** An unattended writer to published evidence; bounded by the role's key list and by the vulnerability gate.

## 4. Verification and closure

Verified 2026-12-18:

1. The nightly role exists, and the nightly workflow succeeded in its latest runs (checked 2026-12-18).
