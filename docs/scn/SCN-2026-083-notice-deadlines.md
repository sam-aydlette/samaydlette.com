# SCN-2026-083 — Significant Change Notification & Security Impact Analysis
## Each adaptive change's notice shows when it was due and given, and an overdue one fails a daily check

| | |
| --- | --- |
| **SCN ID** | SCN-2026-083 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Adds a scheduled check and changes what two signed files say: the significant
change notifications and the policy index. No status changes.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** Each finished adaptive change's published notification
  carries its notice's due date (10 business days after the change finished),
  the date it was given, and whether it was on time or late. The given date is
  carried from the published, signature-verified file. A notice published as
  late keeps that result and the dates it was judged by, even if the change's
  finish date is edited later. When the published file cannot be fetched, the
  build stops unless the signed published manifest shows there never was one. A
  daily workflow, scn-deadlines.yml, compares the register with the
  published file and fails when a notice is overdue. It also fails when a
  rule record is past the date it was to be rechecked. The policy index now lists
  every policy and procedure under docs/ and the bootstrap runbook, shows all
  seven required fields in its Markdown form, and stops the build on an
  unclassified document or a blank field.
- **Reason:** SCN-ADP-NTF had no check that notices were given in time and no
  published statement of the late ones. For CDS-CSO-IRP, no test showed the
  index was complete: it left out the three runbooks, the app deployment, SCN,
  verification and bootstrap procedures, and its Markdown form left out the
  summary and version.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Late notices:** 23 finished changes are published as late: SCN-2026-001 to
  -006, -008 and -009, whose notifications were first published on 2026-12-18,
  and SCN-2026-051 to -065, which were recorded late.
- **What it does not see:** a change that finished but is not recorded as
  finished, or was never recorded.
- **Business days:** Monday to Friday. Federal holidays are not skipped, so a
  due date can only be earlier than FedRAMP's count.
- **Policy index:** 35 documents (28 before).

### Verification plan (post-implementation)

1. The published `significant-change-notifications.json` gives every finished
   adaptive change a due date, a given date and a result, and counts 23 late.
2. The `SCN deadlines` workflow passes on the published file.
3. The published `policy-index.json` lists 35 documents, each with all seven
   fields.
4. `verify-published` passes.
