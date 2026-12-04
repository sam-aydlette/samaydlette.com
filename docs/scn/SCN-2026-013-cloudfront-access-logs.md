# SCN-2026-013 — Significant Change Notification & Security Impact Analysis
## CloudFront access logs; CKV_AWS_86 and CKV_AWS_310 given true decisions

| | |
| --- | --- |
| **SCN ID** | SCN-2026-013 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Adds logging to an existing component and corrects two decision records. That
is more than routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow to a third party, or interconnection: the logs go
  to the existing logs bucket in the same account;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - The CloudFront distribution delivers its access logs, through CloudFront
    standard logging v2, to the logs bucket's `cloudfront/` prefix, kept 400
    days. Three resources are added to the bootstrap stack; they are inventoried
    as attributes of the distribution.
  - DEC-009 covers CKV_AWS_310 (origin failover) only, with a true reason: the
    two origins serve different paths and are not a redundant pair.
  - DEC-051 records CKV_AWS_86 (access logging) as a false positive: the check
    reads only the legacy logging block.
- **Reason:** CloudFront access logs were documented as delivered but never
  arrived, and DEC-009 published a failover reason for the logging check.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **New capability:** a record of every request the distribution serves (AU-2,
  AU-12). Viewer IP addresses are in the logs; the bucket is private,
  public-access-blocked, TLS-only, and expires objects after 400 days.
- **Permissions:** the bucket policy already allowed the log-delivery service
  to write under `cloudfront/`, and the plan role's read-only access already
  covers log deliveries. The first apply showed the operators group could not
  create the delivery, so a second change adds a scoped inline policy to that
  group (`aws_iam_group_policy.operators_log_delivery`): the delivery actions
  on log-delivery sources, destinations and deliveries in us-east-1, the
  Describe and vended-log actions that have no resource ARN, and reading and
  writing the logs bucket's policy, which AWS may append to. Approved by the
  operator, 2026-12-04. It first named only this stack's two resources; the
  next apply found a source, destination and delivery made in the CloudFront
  console on 2026-06-18, outside Terraform, which had delivered one file and
  none since (the bucket policy allows only `cloudfront/`). The scope was
  widened to all log-delivery resources in us-east-1 so the operator could
  remove them (operator-approved, 2026-12-04).
- **Cost:** no charge for log delivery; S3 storage only.

### Verification plan (post-implementation)

1. The operator applies the bootstrap stack from a synced `main`: first the
   operators group policy alone (`-target`), then deletes the console-made
   delivery, destination and source, then applies the full stack, whose plan
   shows only the remaining log-delivery additions.
2. Log objects appear under `cloudfront/` in the logs bucket.
3. After the deploy: the published VDR lists CKV_AWS_86 as a false positive
   (DEC-051) and CKV_AWS_310 under DEC-009; `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-04, for #647, #648 and #649. The pull requests were deployed together, as `b495c37`, on 2026-12-04;
the earlier merges' deploy runs were cancelled before their deploy job, so
this was the first deploy of each.

1. The operator applied the bootstrap stack in the order above. Live, there is
   one delivery source on the distribution, one destination and one delivery,
   all managed by Terraform; the console-made set is gone.
2. Log objects arrive under `cloudfront/` in the logs bucket (the first at
   21:10 UTC).
3. The published VDR records CKV_AWS_86 under DEC-051 and CKV_AWS_310 under
   DEC-009, and `make verify-published` passed.
