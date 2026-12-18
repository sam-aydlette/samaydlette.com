# SCN-2026-068 — Significant Change Notification & Security Impact Analysis
## Seven significant change rules recorded as Implemented

| | |
| --- | --- |
| **SCN ID** | SCN-2026-068 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-18 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change moves seven rule records in `data/frr-records.json` from Not
Demonstrated to Implemented, which changes the published Security Decision Record
and the trust center's posture. A change to published rule statuses is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** Required Information (SCN-CSO-INF), Historical
  Notifications (SCN-CSO-HIS), Human and Machine-Readable Notifications
  (SCN-CSO-HRM), Maintain Audit Records (SCN-CSO-MAR), Additional Relevant
  Information (SCN-CSO-ARI), Notification Mechanisms (SCN-CSO-NOM) and No
  Notification Requirements (SCN-RTR-NNR) are Implemented. Each record cites the
  published artifacts, the deploy steps and the tests that show it. The operator
  approved the statuses on 2026-12-18, after the evidence was live (verified on
  the deploys of 99294f3 and f1d3df6).
- **Reason:** the notifications (SCN-2026-048) and the evaluation log
  (SCN-2026-049) are built and verified live; the records still said Not
  Demonstrated.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Claim strength:** the claims gate (`frr.claims`) holds each Implemented record
  to evidence that resolves in the repository; it reports no unsupported claim.
- **Stated limit:** Historical Notifications is Implemented by a mechanism that
  keeps every notification. The system is younger than 12 months, so the full
  window cannot be shown before 2027-06, and the record says so.
- **Not changed:** Notification Requirements for adaptive changes (SCN-ADP-NTF)
  stays Not Demonstrated until its deadline is checked, and Emergency Changes
  (SCN-CSO-EMG) and the transformative-change rules stay as they are.

### Verification plan (post-implementation)

1. The deploy's claims gate passes.
2. The published Security Decision Record shows the seven rules Implemented with
   their evidence, and the trust center's rule counts change by seven.
3. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of d35bed3 (run 50387644098).

1. The deploy's claims gate passed.
2. The published trust center reports 56 rules Implemented and 27 Not
   Demonstrated (49 and 34 before), with the seven rules' evidence in the Security
   Decision Record.
3. `make -C infrastructure verify-published`, run from that commit, passes.
