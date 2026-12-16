# SCN-2026-038 — Significant Change Notification & Security Impact Analysis
## Secure Configuration Guide re-scoped to what customers get

| | |
| --- | --- |
| **SCN ID** | SCN-2026-038 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-16, verified.** |
| **Date initiated** | 2026-12-15 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change corrects a published certification-package artifact and changes
nine rule records, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or Lambda change;
- no new tool, feed or data flow;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the Secure Configuration Guide gains a customer
  section, first in both forms. It states that customers get no top-level
  administrative or privileged account, describes the one customer account (the
  Silk Reeling user: access, configuration, operation, decommissioning) and
  lists the settings that protect it, each compared through a baseline setting
  or marked not observed with the reason. The provider's own accounts and
  settings stay in the guide, labelled as a hardening baseline no customer
  operates; the signed export and the nightly `scg.compare` keep running on
  them unchanged.
- **Reason:** the guide published on 2026-12-14 (SCN-2026-036, SCN-2026-037)
  treated the provider's accounts (the AWS root user, the GitHub owner, the
  operator, the CI roles) as the top-level administrative and privileged
  accounts. FedRAMP's definition (FRD-TLA) places them within the offering, for
  a customer organization. The operator raised the reading on 2026-12-15, so
  claims made under the provider reading are corrected here.
- **Status changes** (operator-approved 2026-12-15):
  - Secure Defaults (SCG-CSO-SDF): Not Demonstrated → Not Applicable.
  - Comparison Capability (SCG-ENH-CMP): Partially Implemented → Not Applicable.
  - Versioning and Release History (SCG-ENH-VRH): Implemented → Not Applicable.
  - Recommended Secure Configuration (SCG-CSO-RSC), Public Secure Configuration
    Guidance (SCG-CSO-PUB), Use Instructions (SCG-CSO-AUP) and Machine-Readable
    Guidance (SCG-ENH-MRG): Implemented, re-justified on the customer section.
  - Export Capability (SCG-ENH-EXP): Partially Implemented, re-justified on the
    customer-facing settings.
  - API Capability (SCG-ENH-API): Not Demonstrated, with its reason.
  - Rules: 48/16/35/38/17 → 47/15/34/38/20 (Implemented / Partially
    Implemented / Not Demonstrated / Impractical / Not Applicable).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Controls:** no enforced setting changes. The provider baseline's comparison
  keeps running twice a day.
- **Claims:** three rules move to Not Applicable with the missing trigger named;
  one Implemented claim (SCG-ENH-VRH) and one Partially Implemented claim
  (SCG-ENH-CMP) are withdrawn as such.
- **Sensitive information:** the customer section names no user; it describes
  the account type and the pool's settings.

### Verification plan (post-implementation)

1. The deploy publishes guide version 1.2.0 with the customer section first, and
   verify-published passes.
2. The published SDR shows the statuses above and 47/15/34/38/20.
3. The next evidence nightly's `scg.compare` still passes.

## 4. Verification and closure

Verified 2026-12-16, on the deploy of 1cefc38 (run 49861102732):

1. The published guide is version 1.2.0, with the customer section first, and
   verify-published passes.
2. The published SDR shows Secure Defaults (SCG-CSO-SDF), Comparison Capability
   (SCG-ENH-CMP) and Versioning and Release History (SCG-ENH-VRH) Not
   Applicable; Recommended Secure Configuration (SCG-CSO-RSC), Public Secure
   Configuration Guidance (SCG-CSO-PUB), Use Instructions (SCG-CSO-AUP) and
   Machine-Readable Guidance (SCG-ENH-MRG) Implemented; Export Capability
   (SCG-ENH-EXP) Partially Implemented; and API Capability (SCG-ENH-API) Not
   Demonstrated (published as Not Implemented in FedRAMP's schema). Rules 47
   Implemented, 15 Partially Implemented, 34 Not Demonstrated, 38 Impractical,
   20 Not Applicable.
3. The evidence nightly after the deploy (run 49867646750) ran `scg.compare`,
   and the status beacon lists it as `pass`.
