# SCN-2026-041 — Significant Change Notification & Security Impact Analysis
## The vulnerability pipeline brought to the method paper's current version

| | |
| --- | --- |
| **SCN ID** | SCN-2026-041 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open.** Closes when the verification plan passes. |
| **Date initiated** | 2026-12-15 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change alters how published vulnerability evidence is rated and what the
signed conformance results report, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the method paper
  (`website/research/vulnerability-evidence.html`) changed on 2026-12-10 and
  2026-12-12. It added conformance tests T75 to T89 for two models: rating a
  configuration finding by its check record's precondition (REQ-LEV-9 to -12),
  and the impact model (REQ-PAI-1, -3, -4, -6 to -8). The pipeline still runs
  profile `vdr-method/2026-11-04.1`. This SCN covers the PRs that bring the
  pipeline to the current paper. The first adds T75 to T89 to the published
  conformance results.
- **Reason:** the VDR/VER review of 2026-12-15. The operator chose to update the
  pipeline rather than keep a published deviation.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **First PR (conformance):** the signed conformance results grow from 74 to 89
  tests. On 2026-12-15 that changes 18/16/38/2 to 18/19/50/2 (implemented /
  partial / not implemented / not applicable). T77, T78 and T85 are partial;
  the other twelve are not implemented. All mapped tests pass.
- **Later PRs:** each states its effect on the published ratings here before
  it merges.

### Verification plan (post-implementation)

1. After each deploy, the published `conformance-results.json` lists T1 to T89,
   and every mapped test passes.
2. When the last PR lands, the VDR names the new profile version, and the
   published ratings follow the current paper.

## 4. Verification and closure

Not yet verified.
