# SCN-2026-026 — Significant Change Notification & Security Impact Analysis
## The operator's standing access becomes read-only; writes need an MFA-gated role

| | |
| --- | --- |
| **SCN ID** | SCN-2026-026 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open.** Closes when the two applies are verified live. |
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
  - `docs/runbooks/operator-elevation.md`: how to elevate, break-glass and the
    two-step first rollout.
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

Not yet verified.
