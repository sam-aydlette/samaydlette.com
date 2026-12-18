# SCN-2026-066 — Significant Change Notification & Security Impact Analysis
## Records must agree with each other, the documentation and git

| | |
| --- | --- |
| **SCN ID** | SCN-2026-066 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-18 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change adds a blocking gate (`records.agree`) to the pull request stage. It
fails a change when the decision register, the SCN records or the repository's
documentation state the same date or status differently, or when a record is closed
before a pull request it cites merged. A new gate on how compliance records are
kept is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** `scripts/check-record-agreement.py` reads the decision
  register, the SCN register, each SCN record and its README row, the tracked
  Markdown and HTML documentation, and first-parent git history. It fails on a
  disagreement and prints how many claims it checked, agreed and skipped. The gate
  is registered in `infrastructure/schemas/gate-modes.json` with a known-bad
  fixture built from DEC-001's drift.
- **Reason:** DEC-001's closure date said 2026-05-08 in the register while the
  README, the architecture decisions and the commit said 2026-06-15 (corrected
  under SCN-2026-051). Nothing checked that the copies agreed.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** raised. A disagreement between records now stops the
  pull request instead of reaching the published notifications.
- **What it does not judge:** undated status words ("remains open"), sentences
  with a second ID or date between the ID and the verb (skipped and counted), and
  pull request descriptions (they need the GitHub API).
- **Limit:** the git-history comparison needs full history. CI checks out the
  latest commit only, so there it reports itself as skipped; it runs in a local
  `make check`.
- **First finding:** SCN-2026-009 gave 2026-12-03 as its closure date, although #638, which
  joined it, merged on 2026-12-04. Its closure is corrected to 2026-12-04, the
  deploy that carried #638, with the original date kept in a correction note.
- **Published content:** SCN-2026-009's closure date changes in the published
  notifications; this record is added.

### Verification plan (post-implementation)

1. The pull request's `make gates STAGE=pr` runs `records.agree` and passes.
2. After the deploy, the published notification for SCN-2026-009 shows the
   2026-12-04 closure, and this record appears; `verify-published` passes.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of f1d3df6 (run 50363624791), which carried #745 to #748.

1. The pull request's `make gates STAGE=pr` ran `records.agree` and passed, as it
   has on every pull request since.
2. The published notification for SCN-2026-009 shows the 2026-12-04 closure, and
   this record's notification is published.
3. `make -C infrastructure verify-published`, run from that commit, passes.
