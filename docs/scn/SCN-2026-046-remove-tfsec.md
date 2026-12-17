# SCN-2026-046 — Significant Change Notification & Security Impact Analysis
## Checkov is the one Terraform scanner; tfsec is removed

| | |
| --- | --- |
| **SCN ID** | SCN-2026-046 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-17, verified.** |
| **Date initiated** | 2026-12-17 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change removes a scanning tool from the deploy and the evidence nightly and
a feed from the detection gate, and so changes what the published VDR contains.
That is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external tool or feed (one is removed);
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** tfsec no longer runs in the deploy's security scan or
  the evidence nightly. The detection gate (G7) no longer requires a tfsec feed;
  the VDR builder no longer ingests tfsec output; the KSI method `checkov-tfsec`
  becomes `checkov`.
- **Reason:** tfsec is end of life and cannot parse Terraform import blocks.
  Every condition it reported is reported by Checkov on the same resource.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Coverage kept:** each of the six tfsec findings in the published VDR has a
  Checkov finding for the same condition on the same resource, under the same
  decision: AVD-AWS-0015 and CKV_AWS_35 (DEC-029), AVD-AWS-0162 and CKV2_AWS_10
  (DEC-032), AVD-AWS-0089 and CKV_AWS_18 (DEC-028), and AVD-AWS-0132 on three
  buckets and CKV_AWS_145 (DEC-029).
- **Published counts:** the VDR loses the six duplicate tfsec findings. No
  decision, rating or rule status changes.
- **tfsec's own exclusions:** `.tfsec/config.yml` excluded two checks.
  IAM wildcards are reported by Checkov (CKV_AWS_355, CKV_AWS_356) under DEC-027;
  Lambda tracing by Checkov CKV_AWS_50, skipped in `.checkov.yaml` under DEC-014.

- **Retired records:** with tfsec gone, nothing matches the AVD-AWS-0015,
  AVD-AWS-0089, AVD-AWS-0132 and AVD-AWS-0162 entries in the check vectors
  (`infrastructure/schemas/check-vectors.json`) and the check records
  (`data/check-records.json`). The operator directed their retirement
  (2026-12-17); each Checkov equivalent keeps its own vector and record.

### Verification plan (post-implementation)

1. The deploy succeeds and the published VDR has no finding from tfsec, and
   still has the four Checkov equivalents above under their decisions.
2. The published KSI method results name `check:checkov`.
3. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-17, on the deploy of 567e84c (run 50148823375):

1. The published VDR has 81 findings (87 before), none from tfsec; the Checkov
   equivalents remain under their decisions: CKV_AWS_35 and CKV_AWS_145
   (DEC-029), CKV2_AWS_10 (DEC-032), CKV_AWS_18 (DEC-028).
2. The published Security Decision Record names the method `check:checkov`;
   `check:checkov-tfsec` no longer appears.
3. `make -C infrastructure verify-published`, run from that commit, passes.
4. The retired AVD check vectors and check records (#738) matched no finding
   after this deploy, so their removal changes no published output.
