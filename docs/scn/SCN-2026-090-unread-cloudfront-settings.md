# SCN-2026-090 — Significant Change Notification & Security Impact Analysis
## A failed CloudFront read is reported as unassessed, and stale statements are corrected

| | |
| --- | --- |
| **SCN ID** | SCN-2026-090 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes how the daily live check reports a CloudFront read that failed, and the
published reason for one accepted risk.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** when the daily Lambda cannot read the CloudFront
  distribution, it now lists the two settings as unread. The policy then raises
  resource_read_error and not the HTTPS and TLS findings, as it already does for
  S3 buckets. DEC-007 (no web application firewall) keeps its decision with a
  corrected reason, and so does DEC-010 (functions outside a VPC). Several documents are corrected to match the system.
- **Reason:** an outage was reported as two failed security settings that were
  never observed. DEC-007 said the system had no sign-in, which stopped being
  true when the Silk Reeling app was added. DEC-010 said the functions had no
  internet egress and no sensitive data; neither is true.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** unchanged. A failed read still makes the
  distribution non-compliant; only the named cause changes. Empty settings with
  no declared read failure still fail both rules.
- **Accepted risk:** the decisions, ratings and review dates of DEC-007 and
  DEC-010 do not change. Their residual risks are now stated, with what would
  reopen them.

### Verification plan (post-implementation)

1. The daily live check still evaluates the distribution and passes.
2. The published vulnerability report shows the new reasons for DEC-007 and
   DEC-010.
3. `verify-published` passes.
