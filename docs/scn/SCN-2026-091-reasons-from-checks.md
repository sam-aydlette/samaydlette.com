# SCN-2026-091 — Significant Change Notification & Security Impact Analysis
## The Security Decision Record writes its reasons from checks

| | |
| --- | --- |
| **SCN ID** | SCN-2026-091 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes how the Security Decision Record states what is missing for each rule and
Key Security Indicator (KSI) that is not met.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** each rule and KSI that is not met now lists its gaps, and
  each gap names the check that closes it. The published reason is written from
  the gaps still open. When every gap is closed, the record says it is ready for
  the operator's review.
- **Reason:** the reasons were typed by hand, and several still said that
  something was missing after it had been built and published.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Statuses:** a closed gap never raises a status; the operator decides. On
  2026-12-23 the operator decided that five rules whose gaps are all closed are
  Implemented: CDS-CSO-IRP, IEC-CSO-EFR, MAS-CSO-FLO, MAS-CSO-IIR and VER-RPT-HLO.
  The record for IEC-CSO-EFR states that the first evaluations were late.
- **Verification strength:** higher. The claim check now also refuses a KSI that
  does not name the methods it lacks, a gap that has been closed in the
  repository, and a statement of what is in place with no evidence.
- **Published evidence:** a gap that waits for published evidence counts as
  closed only when the build holds the verified published manifest. Otherwise the
  record says it is not confirmed.

### Verification plan (post-implementation)

1. Compare every published reason with the live evidence it names.
2. Rule statuses change for those five rules only: Implemented goes from 56 to 61.
3. `verify-published` passes.
