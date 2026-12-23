# SCN-2026-084 — Significant Change Notification & Security Impact Analysis
## Events are evaluated for FedRAMP reportability in a published incident log

| | |
| --- | --- |
| **SCN ID** | SCN-2026-084 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Adds a register, a build check and a signed published artifact to the compliance
engine. No rule status changes.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party, and nothing is sent to anyone;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** data/incidents.json holds one entry per event
  evaluated, with whether it is a FedRAMP Reportable Incident, the reason, and
  any Incident Rating estimate. scripts/package/build-incident-log.py checks it
  and publishes it as incident-reports.json (signed) and .md on every deploy. A
  reportable incident is rated N5 until an estimate is recorded, and an estimate
  must match the IEC-CSO-EFI scale, read from the vendored rules. The build
  fails while a decision record about a GuardDuty finding has no incident entry.
  The first entries are the three root sign-ins GuardDuty reported, as drafts
  for the operator to decide.
- **Reason:** IEC-CSO-EFR, IEC-CSO-DPR and IEC-CSO-EFI ask for incidents to be
  evaluated, rated and logged with reasons. The runbook described handling an
  incident but no evaluation had been recorded.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** raised. A decided GuardDuty finding can no longer
  go without a reportability evaluation; before, nothing noticed.
- **Published content:** one new signed artifact with a Markdown rendering,
  listed in the Certification Package Overview. The Security Decision Record's
  text for five rules changes. The counts per status do not.
- **What it does not do:** it builds none of the Initial, Ongoing or Final
  Incident Reports, and it sends nothing. Nothing catches a missed evaluation
  for an event GuardDuty did not report.
- **Between merge and deploy:** the evidence nightly stops, because the
  published manifest does not list the new file yet. Deploy soon after merging.

### Verification plan (post-implementation)

1. `incident-reports.json` and `.md` are served with their signature bundle, and
   carry the published inventory's `signal_id`.
2. The three root sign-ins show as drafts unless the operator has decided them.
3. The Security Decision Record shows the same count for each status as the
   deploy before.
4. `verify-published` passes.
