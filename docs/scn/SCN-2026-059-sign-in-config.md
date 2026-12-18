# SCN-2026-059 — Significant Change Notification & Security Impact Analysis
## Silk Reeling sign-in configuration is pinned and published

| | |
| --- | --- |
| **SCN ID** | SCN-2026-059 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-27, verified.** |
| **Date initiated** | 2026-06-26 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #161, #162, #165, #170 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-26 to 2026-06-27, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Changes how the app's browser client receives its sign-in configuration, and the deploy role's rights to publish it. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The Cognito app client stopped being recreated on every deploy (its ID is pinned), and the app's public sign-in settings are published as a static file on the site, with the deploy role able to write that one object.
- **Reason:** Repair a sign-in outage caused by the client ID changing on each deploy.
- **Related:** Follow-on to SCN-2026-002.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; the published values (client ID, domain, redirect) are public by design of the OAuth flow.

## 4. Verification and closure

Verified 2026-12-18:

1. The sign-in configuration file is served (checked live).
