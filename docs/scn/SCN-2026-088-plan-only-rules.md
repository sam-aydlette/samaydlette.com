# SCN-2026-088 — Significant Change Notification & Security Impact Analysis
## A rule that reads only the plan is not counted as a live check

| | |
| --- | --- |
| **SCN ID** | SCN-2026-088 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Corrects how the compliance engine counts one policy rule.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The rule that a signing key names its one signer reads only the Terraform plan, but was counted and published as a passing daily live check. It is now marked plan_only: the KSI count and the runtime signal give it no live credit.
- **Reason:** A check that cannot fail is not evidence (design principle 8).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Enforcement:** unchanged. The rule still stops a plan whose signing key does
  not name its one signer.
- **Claims:** corrected downward. Automating Secret Management (KSI-SVC-ASM) and
  Ensuring Least Privilege (KSI-IAM-ELP) each lose one live method. No status
  changes.
- **Residual:** nothing checks daily that the live key policy still names one
  signer.

### Verification plan (post-implementation)

1. The published Security Decision Record lists no live
   `signing_key_signer_not_pinned` method, and KSI statuses are unchanged.
2. `verify-published` passes.
