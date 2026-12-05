# SCN-2026-015 — Significant Change Notification & Security Impact Analysis
## Evaluation timeliness reported; VER-TFR-EVU Implemented

| | |
| --- | --- |
| **SCN ID** | SCN-2026-015 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open.** Closes when the pull request is verified live. |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes what the compliance engine reports: each VDR record gains the time
from detection to evaluation and whether it met the rule, and one rule moves
to Implemented. That is more than routine-recurring maintenance, so it is
Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `scripts/build-vdr-report.py` adds `evaluation_days`, `evaluated_late`
    and `evaluation_explanation` to every finding and risk-accepted record.
    The limit (5 days for Class C) comes from the pinned FedRAMP rules.
  - Tests cover on time, late, a finding detected before its first build,
    a risk-accepted record, and the limit coming from the rules.
  - VER-TFR-EVU is recorded as Implemented. The rule is a SHOULD, so a late
    evaluation is reported, not gated.
- **Reason:** the VDR carried detection and evaluation times, but nothing
  compared them with the rule.
- **Disclosure:** when this landed, 32 findings from Security Hub and
  GuardDuty had been evaluated 8 to 11 days after detection, because those
  feeds were first ingested on 2026-12-01. The published records show it.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **No new failure mode:** the fields are reported; no gate reads them.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy:
   - the published SDR counts one more Implemented rule than before;
   - every record in the published VDR carries the three evaluation fields,
     and the late ones match the detection and evaluation dates;
   - `make verify-published` passes.
