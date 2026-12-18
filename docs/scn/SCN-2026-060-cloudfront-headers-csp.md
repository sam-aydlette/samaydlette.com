# SCN-2026-060 — Significant Change Notification & Security Impact Analysis
## CloudFront managed as code, with security headers and an enforcing CSP

| | |
| --- | --- |
| **SCN ID** | SCN-2026-060 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-30, verified.** |
| **Date initiated** | 2026-06-26 |
| **Recorded** | 2026-12-18, retroactively |
| **Changes** | #164, #176, #181, #186 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged 2026-06-26 to 2026-06-30, before the security impact analysis existed. Its pull
requests declared no SCN type or a routine one, and it was never recorded as a
significant change. A review on 2026-12-18 of changes merged between the first SCN
and the analysis found it (see `pre-analysis-review-2026-12-18.md`). The Adaptive
Change notification deadline (SCN-ADP-NTF) was missed; the first notification is
the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

Changes the boundary's response headers and content security policy, and removes a third-party script origin. That makes it Adaptive. Not Transformative: same cloud provider and region; no customer-facing authentication model change; no new external party; no federal data; no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** KaTeX is self-hosted, so no page loads script from a CDN. The CloudFront distribution and its origin access control moved into the operator-applied bootstrap stack. The static site sends HSTS, X-Frame-Options, nosniff, a referrer policy and an enforcing Content-Security-Policy with script-src 'self'. #186 restored the CSP to source after a partial merge left live and code apart.
- **Reason:** Remediate POAM-031 (no security headers) and remove an external script dependency.
- **Related:** POAM-031 (DEC-031).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New risks:** None new; frames and styles were tightened further by SCN-2026-064.

## 4. Verification and closure

Verified 2026-12-18:

1. The site sends HSTS and a CSP whose script-src is 'self' (checked live).
