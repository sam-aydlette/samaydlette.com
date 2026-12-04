# SCN-2026-011 — Significant Change Notification & Security Impact Analysis
## The operator's status decisions of 2026-12-04, and an Impractical status for KSIs

| | |
| --- | --- |
| **SCN ID** | SCN-2026-011 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

One change, delivered in two pull requests.

## 1. Categorization (SCN-CSO-EVA)

Changes what the compliance engine reports. Three rule records change status,
and a fourth status becomes possible for Key Security Indicators. That is more
than routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - Pull request 1, the rule records:
    - CMU-CSO-CAT is Not Applicable: there are no agency tenants.
    - IVV-CSO-DUS is Not Applicable: no representative samples are used.
    - SCN-TRF-TPR is Impractical (no-outside-party, no-budget). Its stand-in
      is that every transformative row in the register names its assessor or
      says why none was engaged, enforced by a test.
  - Pull request 2, KSIs:
    - A KSI can be recorded as Impractical, with its reasons, once the
      operator approves it.
    - KSI-CED-RAT and KSI-PIY-RES are recorded so (one-person). An Impractical
      KSI is reported as not met, and it stays on the list of KSIs short of
      two methods.
- **Reason:** the operator's decisions of 2026-12-04 on six candidates flagged
  in review. The sixth, KSI-PIY-RIS, stays Not Demonstrated because one engineer
  can build it.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **What could be overstated:** a status change that counts as met. None does.
  - Not Applicable names the missing trigger. Impractical names its reason, and
    the claims gate checks both.
  - An Impractical KSI is never Implemented. FRC-CSX-VVK still counts it as
    short of two methods.
- **Cost:** none.

### Verification plan (post-implementation)

1. After each pull request deploys:
   - the published SDR's counts match the records;
   - the Trust Center shows the same counts;
   - `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-04, for #644 and #645. The pull requests were deployed together, as `b495c37`, on 2026-12-04;
the earlier merges' deploy runs were cancelled before their deploy job, so
this was the first deploy of each.

- The published SDR counts rules as 25 Implemented, 77 Not Demonstrated, 37
  Impractical and 15 Not Applicable, and KSIs as 9 Implemented, 2 Impractical,
  1 Not Applicable and 34 Not Demonstrated, matching the records.
- The Trust Center shows the same counts.
- `make verify-published` passed, and all 26 published artifacts are inside
  their freshness windows.
