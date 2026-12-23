# SCN-2026-082 — Significant Change Notification & Security Impact Analysis
## The runtime signal says how many KSIs it really checked live

| | |
| --- | --- |
| **SCN ID** | SCN-2026-082 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes what the runtime signal and the Trust Center report about the daily live
comparison. No status, gate or permission changes.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The runtime Lambda counts a KSI as checked live only
  when a policy rule naming it evaluated a live resource of one of the rule's
  types, and its signal now carries that count, the total, and the KSIs with no
  live check. A rule that could not judge a resource did not check it, as in
  SCN-2026-087. The rules' annotations are packaged with the compiled policy so
  the Lambda can work this out. The Trust Center states the count and names the
  unchecked KSIs. A signal without the new fields reads as unknown.
- **Reason:** The Trust Center said 46 KSIs were compared with the live system
  and 0 were not assessed. The 46 was the size of the deploy signal's KSI list.
  Today's rules name 15 KSIs, so most had no live check.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Claims:** corrected downward. The published number falls from 46 to the KSIs
  a rule really checked, and the rest are named.
- **Gates:** unchanged. The divergence status, the regressions and what blocks a
  deploy are decided as before.
- **Published content:** the runtime signal's `divergence` block, its schema,
  trust-center.json and the Trust Center page.
- **Rollout:** the Trust Center says the count is unknown until the updated
  Lambda has run once.

### Verification plan (post-implementation)

1. After the next daily run, the runtime signal's `divergence` block carries
   `ksis_compared`, `ksis_total` and `ksis_without_live_check`, and the first
   plus the length of the last equals the second.
2. The Trust Center page shows the same count and names the KSIs with no live
   check.
3. The KSIs counted match those with an OPA method at the live stage in the next
   published Security Decision Record.
4. `verify-published` passes.
