# SCN-2026-033 — Significant Change Notification & Security Impact Analysis
## Assume it's automatable: a low prediction score no longer clears a reachable finding of unknown automation

| | |
| --- | --- |
| **SCN ID** | SCN-2026-033 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-14, verified.** |
| **Date initiated** | 2026-12-13 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The triage policy, which decides likely exploitability and blocking, gains a
step, and two rule records change status, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- no new tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** in `policies/triage.rego`, after the floor and the
  no-direct-impact check and before the prediction score, an internet-reachable
  finding whose CVSS vector leaves attack vector, privileges or user interaction
  unknown is likely exploitable (`assumed-automatable`) when its prediction
  score is below the threshold. A vector that shows a barrier still lets the score decide. The VDR's
  methodology names the step.
- **Reason:** Assume It's Automatable (VER-EVA-AIA) requires assuming
  exploitation can be automated unless there is evidence otherwise. A low
  prediction score with no vector cleared such a finding without evidence.
  VER-EVA-AIA moves from Not Demonstrated to Implemented, and Vulnerability
  Response (VDR-CSO-RES), whose plan was this build, from Partially Implemented
  to Implemented (approved by the operator, 2026-12-13).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Live set:** no published finding carries a prediction score today (there
  are no CVE findings), so no finding changes. The golden triage report is
  unchanged.
- **New failure mode:** a future CVE finding on a reachable component, with a
  low score and an incomplete vector, is likely exploitable where it was not,
  which can shorten its deadline and, at the top impact level, block.
- **Test input changed:** `test_rules_missing_a_timeframe_cell_fail_closed`
  now gives its finding a vector showing a barrier (`PR:L`), so it still reaches
  the not-likely-exploitable cell its fixture removes (operator-approved).
- **Cost:** none.

### Verification plan (post-implementation)

1. The next deploy's and nightly's VDR methodology names the assumed-automatable step.
2. `make verify-published` passes.
3. The published trust center and SDR show VER-EVA-AIA and VDR-CSO-RES as Implemented.

## 4. Verification and closure

Verified 2026-12-14:

1. The deploy of 6a92ab5 published a VDR (01:04Z) whose methodology names the
   assumed-automatable step in the Figure 7 order. The evidence nightly that
   followed passed and published one (01:13Z) with the same methodology.
2. `make verify-published` (from 6a92ab5): PASS.
3. The published trust center (commit 6a92ab5) and SDR show VER-EVA-AIA and
   VDR-CSO-RES as Implemented; rules 41 Implemented, 14 Partially Implemented,
   44 Not Demonstrated, 38 Impractical, 17 Not Applicable.
