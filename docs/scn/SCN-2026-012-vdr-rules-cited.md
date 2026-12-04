# SCN-2026-012 — Significant Change Notification & Security Impact Analysis
## Six vulnerability rules cited as Implemented; reviewer corrections

| | |
| --- | --- |
| **SCN ID** | SCN-2026-012 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open.** Closes when the pull request is verified live. |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes what the compliance engine reports: six rules move to Implemented, and
the VDR report's version changes. That is more than routine-recurring
maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - VER-EVA-EIR, VER-TFR-MAV, VER-TFR-MRH, VDR-TFR-PCD, VDR-TFR-PDD and
    VDR-TFR-PSD are recorded as Implemented, each citing the tests that show a
    bad input changes the result. A new test holds the detection artifacts'
    freshness windows inside the strictest Class C cadence (3 days).
  - The VDR report's version becomes 3.0.0, for the summary renamed in #633,
    and a test pins the summary's fields to their version. The trend carries
    its own schema version.
  - The Secure Configuration Guide, the IA policy and the rules of behavior
    stop describing retired controls (HTTP Basic Auth, long-lived AWS keys) and
    name the two long-lived GitHub tokens in use.
- **Reason:** the rules' mechanisms already ran on real inputs but were not
  cited; a reviewer flagged the guide's contradictions and the unversioned
  summary.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **What could be overstated:** a rule counted as met that its mechanism does
  not meet. Each was checked against the rule's text; the ten related rules
  that are only partly built stay Not Demonstrated.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy:
   - the published SDR counts six more Implemented rules than before;
   - the published VDR report carries `report_version` 3.0.0;
   - `make verify-published` passes.
