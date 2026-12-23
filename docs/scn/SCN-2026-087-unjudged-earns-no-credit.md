# SCN-2026-087 — Significant Change Notification & Security Impact Analysis
## A rule that could not judge a resource earns no KSI credit

| | |
| --- | --- |
| **SCN ID** | SCN-2026-087 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes how the compliance engine counts KSI methods, and lowers one KSI status by the operator's decision.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** A policy rule passed whenever it reported no violation, including when the resource could not be read. Such a rule is now unjudged: no credit, no failure, and a finding that names it. The Security Decision Record says so in each KSI. Automating Secret Management (KSI-SVC-ASM) becomes Partially Implemented: it asks for automated rotation, and IAM access keys and the signing keys are replaced by hand.
- **Reason:** Nothing unverified may be reported as compliant (design principle 8).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** raised. A failed read can no longer count toward
  a KSI.
- **Coarse on purpose:** the gate names the unread resource, not the rules it
  silenced, so every rule on that resource's type loses credit at that stage.
- **Published status:** KSI-SVC-ASM moves from Implemented to Partially
  Implemented (operator decision, 2026-12-23). Recomputed from the signals
  published on 2026-12-22, which hold no read error, no other status changes.
- **Plan stage:** the bucket and tag rules evaluated there already fail when a
  value is missing, so they needed no change.

### Verification plan (post-implementation)

1. The published Security Decision Record shows 12 KSIs Implemented and 8
   Partially Implemented, and every KSI carries an `unjudged` list.
2. The status change is reported as a regression with this decision.
3. `verify-published` passes.
