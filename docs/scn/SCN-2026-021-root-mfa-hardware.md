# SCN-2026-021 — Significant Change Notification & Security Impact Analysis
## AWS root MFA moved from Duo to a hardware device; Duo now protects GitHub only

| | |
| --- | --- |
| **SCN ID** | SCN-2026-021 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-07, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes the role of a third-party component: the AWS root account's MFA moved
from the Duo authenticator app to a hardware MFA device, so Duo now protects
the GitHub account only. The operator made the change before 2026-12-02
(verified then and recorded in DEC-025); this SCN records it and corrects the
documentation and inventory that still said otherwise. A changed third-party
component is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - AWS root: MFA is a hardware device; no virtual MFA device, no access keys.
  - Duo: the free authenticator app, used for the GitHub account only; it has
    no tenant or admin API.
  - `docs/rules-of-behavior.md`, `docs/policies/secure-configuration-guide.md`,
    the inventory's `ext::duo-mfa` description and
    `data/third-party-components.json` now say so.
- **Reason:** phishing-resistant MFA for root (IA-2(8)); the documentation
  lagged the change.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Reduced exposure:** root no longer depends on a phone authenticator app.
- **No new failure mode.** No infrastructure, IAM, network or data-flow change.
- **Remaining:** the GitHub account, which can push to main and approve
  production deploys, still uses the Duo app. The operator plans to move it to
  hardware keys; Duo then leaves the inventory.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy, the published inventory's Duo entry describes the GitHub
   authenticator only.
2. Read-only IAM calls still show root MFA on, no virtual device, no access keys.
3. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-07, for #664. It was deployed with #665 as `f3a6252` on 2026-12-07; its own deploy run was cancelled before its deploy job.

1. The published inventory's Duo entry describes the GitHub authenticator app only.
2. Read-only IAM calls show root MFA enabled, no virtual MFA device on root and no root access keys.
3. `make verify-published` passed.
