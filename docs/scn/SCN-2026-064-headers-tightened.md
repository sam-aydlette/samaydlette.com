# SCN-2026-064 — Significant Change Notification & Security Impact Analysis
## Response headers tightened on the site and the app

| | |
| --- | --- |
| **SCN ID** | SCN-2026-064 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-11-05, verified.** |
| **Date initiated** | 2026-09-24 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #347, #350, #441, #448, #450, #453, #492, #494 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-09-24 to 2026-11-05, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Changes the boundary's content security policy and cross-origin headers for both the site and the app. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The site's CSP dropped libsyn frames (media plays through media-src) and 'unsafe-inline' styles. The app path gained its own headers policy, with a CSP pinned to the MediaPipe version it loads. Both send Permissions-Policy, COOP, CORP and COEP.
- **Reason:** Remediate POAM-036 and POAM-037 and the ZAP findings 10055-6 and 90004-2.
- **Related:** POAM-036, POAM-037 (DEC-036, DEC-037); ZAP 10055-6, 90004-2.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; the app's CSP allows only the pinned MediaPipe and model paths and its sign-in domain.

## 4. Verification and closure

Verified 2026-12-18:

1. The site sends COEP, COOP, CORP and Permissions-Policy, and its CSP has no 'unsafe-inline' and no libsyn frame-src (checked live).
2. The app path sends its own CSP and COEP (checked live).
