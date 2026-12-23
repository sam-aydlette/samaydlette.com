# SCN-2026-079 — Significant Change Notification & Security Impact Analysis
## A rule record that says something is missing fails the build once it exists

| | |
| --- | --- |
| **SCN ID** | SCN-2026-079 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes how the compliance engine decides whether a rule record is supported,
and corrects what the records say is missing. No status changes.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** Each Not Demonstrated record in data/frr-records.json,
  and five Partially Implemented ones, lists what it waits on as items a build
  can look up: an artifact, a workflow step, a test, another rule, or a real run
  with a date to look again. The claim check fails when an item exists. A date that
  passes is reported by its own check and stops no deploy. Every Not Demonstrated record's text is rewritten to say what is
  missing today.
- **Also:** eleven documentation links that led nowhere are fixed, and a test
  fails on a link to no tracked file. The incident response runbook no longer
  names a GitHub secret holding AWS credentials, because none exists, and says
  contact instead of mailbox. security.txt uses the current KSI IDs.
- **Reason:** SCN-ADP-NTF said its notifications were not built after they were
  live, and other records named workflow steps in a file that had since been
  split. Nothing noticed, because only the evidence a record cites was checked,
  never what it says is missing.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** raised. A record can no longer go on reporting a
  gap that has been closed; before, only overstated records failed.
- **What it does not judge:** whether the item is enough to meet the rule, which
  stays a person's decision; and an item built under a name the record does not
  give.
- **Published content:** security.txt and the published policies change. The Security Decision Record's text for the Not
  Demonstrated rules changes. The counts per status do not.

### Verification plan (post-implementation)

1. The deploy's post-apply gates run the claim check and pass.
2. The published Security Decision Record shows the new text for SCN-ADP-NTF and
   the same count for each status as the deploy before.
3. The served security.txt matches the repository.
4. `verify-published` passes.
