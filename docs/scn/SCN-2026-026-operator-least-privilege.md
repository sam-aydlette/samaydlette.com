# SCN-2026-026 — Significant Change Notification & Security Impact Analysis
## The operator's standing access becomes read-only; writes need an MFA-gated role

| | |
| --- | --- |
| **SCN ID** | SCN-2026-026 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-10, verified.** |
| **Date initiated** | 2026-12-08 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The operator's IAM access changes shape: one role is added and the operators
group loses its write access. That is more than routine-recurring maintenance,
so it is Adaptive.

It is not Transformative:
- no new service, data flow or interconnection;
- no federal data;
- no customer-responsibility or class change;
- the one new resource is an IAM role inside the existing boundary.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - The operators group loses the six AWS-managed `*FullAccess` policies, among
    them `IAMFullAccess`, and its write policies: the site bucket, the state
    bucket and lock table, the account guardrails, CloudFront log delivery and
    the evidence alerts.
  - The group keeps reads only:
    - the services those policies covered (Get, List and Describe);
    - the site bucket;
    - the existing assessment reads;
    - state reads and lock items for local plans.
  - A new role, `aws_iam_role.operator_admin`, holds the writes:
    - only the operator's user may assume it, only with MFA used within the
      hour, and a session lasts at most an hour;
    - its IAM writes are limited to the roles, groups, users, managed policy and
      OIDC provider the bootstrap stack manages;
    - it may attach only the managed policies the stack attaches;
    - it may not create a console password;
    - its CloudFront writes are limited to the distribution, its function and
      the account's origin access controls and response headers policies.
  - `docs/runbooks/operator-elevation.md`: how to elevate and break-glass. It
    carried the two-step first rollout until closure; section 4 records how the
    rollout actually ran.
- **Reason:**
  - The group's managed policies were the operator's privilege relocated from
    the user, never scoped down. The bootstrap code itself recorded scoping it
    down as a follow-up.
  - With standing write access on long-lived access keys, KSI-IAM-ELP cannot
    honestly be Implemented. Operator decision, 2026-12-08: scope down the
    group before the runtime IAM checks are allowed to count toward ELP.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **IAM:**
  - Standing access narrows from IAM, CloudFront, Route 53, ACM, EventBridge
    and Lambda administration to reads.
  - Writes need MFA and expire within an hour.
  - The role is still IAM administration of the trust root: an inline policy it
    writes on a CI role can grant anything. DEC-026 still covers that residual.
  - Route 53, ACM, Lambda and EventBridge writes leave the operator entirely;
    the deploy role makes them through Terraform.
- **Simulated before apply:** IAM policy simulation of the planned documents
  shows:
  - the group is denied every tested write, including policy creation, access
    key creation, distribution updates, record changes, function updates and
    site-bucket writes;
  - the role is allowed its stack writes, and denied attaching
    `AdministratorAccess`, writing a policy on a role outside the stack,
    creating a user, a console password, or a function update.
- **New failure mode:** an apply that needs a write the role lacks fails. The
  old path is gone after step 3. Recovery is a policy fix through the root user
  (break-glass), recorded in the runbook.
- **Lockout:** the first rollout is two applies. The role is created and
  tested before the group's write access is removed.
- **Cost:** none.

### Verification plan (post-implementation)

1. Apply 1 (targeted) adds 12 resources and destroys none.
2. A session as `operator-admin` with MFA runs a bootstrap `plan` that shows
   only the 11 removals.
3. Apply 2, as `operator-admin`, destroys 11 and adds none.
4. Live check: the group carries no `*FullAccess` policy and the operator's
   standing credentials are denied a write (`SimulatePrincipalPolicy`); the
   role's trust policy requires MFA.
5. The next deploy's inventory lists the new role and the changed group
   policies, and reconciliation passes.

## 4. Verification and closure

Closed 2026-12-10. The rollout differed from the plan in three ways:

- **Apply order.** Apply 1 created the role and its 8 policies and the group's
  state reads (10 resources), then failed on the group's two new policies: a
  group's inline policies share a 5,120-byte limit, and the old ones were still
  in place. The operator assumed the role (its trust policy names the operator's
  user directly, so the group's assume grant was not needed), removed the 11 old
  group items with a targeted apply, then added the two new policies.
- **MFA device.** The operator's existing virtual MFA device no longer produced
  valid codes, and AWS refuses to add a second device without an MFA session
  while one is active. The operator signed in as root to remove it (DEC-052),
  then enrolled a new virtual device (Duo Mobile). A FIDO security key cannot be
  used: AWS accepts only a 6-digit code when the CLI assumes a role.
- **Two gate failures after merge.** The evidence nightly failed reconciliation
  (h) on a Checkov finding on the role's write policy (CKV_AWS_290); DEC-026 was
  extended to cover it (#672). The deploy then failed post-apply on the role
  being unclassified in the boundary (l) and on the root sign-in finding; #676
  classified the role in the trust-root group and recorded DEC-052.

Verified:

1. The operators group carries no `*FullAccess` policy; its inline policies are
   the assessment reads, `operator-read`, `state-read` and
   `assume-operator-admin`.
2. The operator's standing credentials are denied all 12 simulated writes (IAM,
   CloudFront, Lambda, S3, Route 53, ACM, EventBridge) and allowed reads
   (`SimulatePrincipalPolicy`).
3. The role's trust policy allows only the operator's user, with MFA used within
   the hour; sessions last at most an hour.
4. A bootstrap `terraform plan` as the role shows no changes.
5. The deploy of 0cde31c passed reconciliation; its inventory lists the role;
   verify-published PASS; the VDR reports CKV_AWS_290 under DEC-026 and the
   root sign-in under DEC-052. The evidence nightly after it passed.

Residual: the operator's MFA is a 6-digit code, not phishing-resistant. The
role remains IAM administration of the trust root (DEC-026).
