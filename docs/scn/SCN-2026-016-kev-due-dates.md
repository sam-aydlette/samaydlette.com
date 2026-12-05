# SCN-2026-016 — Significant Change Notification & Security Impact Analysis
## CISA KEV due dates set deadlines; VDR-TFR-KEV Implemented

| | |
| --- | --- |
| **SCN ID** | SCN-2026-016 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes a decision the compliance engine makes: the triage policy's deadline
for a known exploited vulnerability, which the past-deadline check reads. One
rule moves to Implemented. That is more than routine-recurring maintenance,
so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `scripts/build-vdr-report.py` keeps CISA's due date for each KEV catalog
    entry, and stops on one that is not a date.
  - `policies/triage.rego` sets a KEV finding's deadline to the earlier of
    its Class C timeframe and the end of CISA's due date, and keeps that date
    when the finding is fully mitigated. Only a false positive has none.
  - The VDR publishes `kev_due_date` on each finding.
  - VDR-TFR-KEV is recorded as Implemented.
- **Reason:** the build fetched the catalog but kept only CVE IDs, so CISA's
  due dates never reached the deadline.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **Gate effect:** a KEV deadline can only move earlier. Any KEV finding
  already blocks the deploy, so blocking does not change. The live VDR has no
  KEV findings.
- **New failure mode:** a malformed due date in the CISA catalog stops the
  build. The catalog fetched on 2026-12-04 parses in full.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy:
   - the published SDR counts one more Implemented rule than before;
   - every finding in the published VDR carries `kev_due_date`;
   - `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-04, for #656. The pull requests were deployed together, as `182c15e` (with the dependency updates #651, #652 and #653), on 2026-12-04; the earlier merges' deploy runs were cancelled before their deploy job, so this was the first deploy of each. A first attempt at `e30f7b1` stopped at the pre-apply detection gate because the Dependabot alerts token had expired; nothing was applied or published, and the operator replaced the token.

1. VDR-TFR-KEV is Implemented in the published SDR.
2. Every finding in the published VDR carries `kev_due_date`; there are no KEV findings live.
3. `make verify-published` passed.
