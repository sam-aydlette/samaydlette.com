# SCN-2026-039 — Significant Change Notification & Security Impact Analysis
## Ten false-positive decisions reclassified as accepted risks

| | |
| --- | --- |
| **SCN ID** | SCN-2026-039 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-16, verified.** |
| **Date initiated** | 2026-12-15 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change alters ten in-force decision records and so the published
vulnerability reports, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change (two Terraform files change only a
  scanner-skip comment);
- no new tool, feed or data flow;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** DEC-003, DEC-004, DEC-008, DEC-012, DEC-014, DEC-015,
  DEC-028, DEC-029, DEC-030 and DEC-043 move from `false-positive` to
  `risk-accepted`, accepted by the senior official. Each keeps its original
  justification and decision dates and appends the reclassification and its
  residual risk.
- **Reason:** the operator's ruling of 2026-12-15 from the VDR/VER review: a
  false positive is a finding whose statement is wrong; a true finding declined
  for design or cost is an accepted risk. Each of these findings is true (no
  replication, no event notifications, no Log4j WAF rules, no reserved
  concurrency, no X-Ray, no AWS Signer, no self-logging on the log bucket, no
  customer-managed key, no geo restriction, no AWS Organization).
- **Kept as false positives:** DEC-027 (read-only actions AWS allows only on
  `*`), DEC-033 (decorative separators WCAG exempts), DEC-039 and DEC-040 (ZAP
  pattern matches) and DEC-051 (CloudFront logs are delivered by standard
  logging v2).
- **Also closed:** DEC-050 (the 2026-11-23 root sign-in), which matched no
  finding: GuardDuty folded that sign-in into the findings the 2026-12-10
  sign-in updated, now tracked under DEC-052. Closed as `remediated`, the
  register's only closed disposition, with the reason stated.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Controls:** none change; every setting stays as it was.
- **Reporting:** on the live inputs of 2026-12-15, 36 findings move from false
  positive to risk-accepted: 86 findings become 24 false positive, 58
  risk-accepted and 4 accepted. They appear in the accepted-vulnerability report
  and carry the remediation clock the method gives every finding that is not a
  false positive.
- **Residual risk:** stated on each record; all low, or none while the trigger is
  absent (DEC-008, DEC-043).

### Verification plan (post-implementation)

1. The deploy and the next evidence nightly pass every gate.
2. The published VDR report shows the ten records' findings as risk-accepted,
   and the accepted-vulnerability report lists them.
3. verify-published passes.

## 4. Verification and closure

Verified 2026-12-16, on the deploy of 1cefc38 (run 49861102732):

1. The deploy and the evidence nightly after it (run 49867646750) passed every
   gate. Two scheduled nightlies on 2026-12-16 failed first, for reasons outside
   this change: a newly published advisory against a CI tool's dependency
   (fixed in #724) and a corrupted download of the tfsec binary (the release
   matches its published checksum; the next run passed).
2. The published VDR report shows all 36 findings under the ten records as
   risk-accepted (DEC-012 and DEC-015 match no current finding). With one new
   accepted root sign-in (DEC-053), 87 findings are 24 false positive, 58
   risk-accepted and 5 accepted. The accepted-vulnerability report lists the
   ten records.
3. verify-published: PASS.
