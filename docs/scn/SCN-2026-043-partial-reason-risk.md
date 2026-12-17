# SCN-2026-043 — Significant Change Notification & Security Impact Analysis
## Partially Implemented records state their reason and resulting risk

| | |
| --- | --- |
| **SCN ID** | SCN-2026-043 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-17, verified.** |
| **Date initiated** | 2026-12-16 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change alters what the published Security Decision Record says for
Partially Implemented rules and KSIs, and what the record validators and the
claims policy require of them, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** each Partially Implemented rule record and KSI entry
  gains its own reason for not being fully implemented and its own resulting
  risk to customers. The SDR prints both in place of the generic risk
  sentence, and the validators, the record schema and the claims policy
  refuse a partial record without either.
- **Reason:** in CR26.v33, FedRAMP Rules (SDR-CSO-FRR) says a partial
  implementation must explain both how the rule is implemented and the reason
  and resulting risk to customers for not implementing it. The records gave
  the reason for 3 of 15 rules, and every risk was one generic sentence.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Statuses unchanged:** 161 rules stay 49 Implemented, 15 Partially
  Implemented, 34 Not Demonstrated, 37 Impractical and 26 Not Applicable.
  No KSI status changes.
- **Text:** the SDR text of 15 rules and 7 KSIs changes. The reasons and risks
  are AI-drafted and approved by the operator on 2026-12-16.

### Verification plan (post-implementation)

1. After the deploy, every Partially Implemented rule and KSI in the published
   Security Decision Record states its reason and its resulting risk to
   customers, and none carries the generic risk sentence.
2. The published counts are unchanged.
3. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-17, on the deploy of d0d997b (run 50059790415):

1. Every one of the 15 Partially Implemented rules and 7 Partially Implemented
   KSIs in the published Security Decision Record states its reason and its
   resulting risk to customers, and none carries the generic risk sentence.
2. The published counts are unchanged: 161 rules, 49 Implemented, 15
   Partially Implemented, 34 Not Demonstrated, 37 Impractical, 26 Not
   Applicable.
3. `make -C infrastructure verify-published`, run from that commit, passes.
