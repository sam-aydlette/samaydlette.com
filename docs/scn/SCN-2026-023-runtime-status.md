# SCN-2026-023 — Significant Change Notification & Security Impact Analysis
## Daily live-status checks of compute and operations resources (VDR-TFR-MVX, part 2)

| | |
| --- | --- |
| **SCN ID** | SCN-2026-023 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-07, verified.** |
| **Date initiated** | 2026-12-07 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The daily runtime Lambda gains read-only status checks for nine resource
types, its role gains read-only actions, and the Cognito user pool gains
deletion protection. That is more than routine-recurring maintenance, so it
is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `infrastructure/lambda/status.js` reads the live status of every Lambda
    function, log group, alarm, EventBridge rule, SNS topic, SQS queue,
    DynamoDB table, API Gateway and Cognito user pool the inventory lists.
  - `infrastructure/policy/runtime_status.rego` (16 rules) decides pass or
    fail. Each rule names its KSI, so drift reports as `diverged` and fails
    the nightly divergence gate. A read that fails is unassessed, never a
    finding.
  - Each rule counts toward one KSI (operator-approved mapping, 2026-12-07):
    KSI-MLA-EVC for the eight status rules, KSI-SVC-SIN for the four
    encryption rules, KSI-RPL-ABO for point-in-time recovery and deletion
    protection, KSI-IAM-APM for MFA and KSI-MLA-LET for API access logs.
    Under the existing KSI decision rule, KSI-MLA-EVC moves from Not
    Demonstrated to Implemented once the runtime signal carries the new
    checks; the operator accepted that on 2026-12-07.
  - The Lambda gains nine AWS SDK clients (operator-approved, 2026-12-07) and
    read-only IAM actions scoped to this system's name prefix, plus the user
    pool and API by exact ARN.
  - `deletion_protection = "ACTIVE"` on the Cognito user pool (operator
    decision, 2026-12-07): the one resource that failed a rule before this
    change.
- **Reason:** these resources were checked for existence and tags only.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **IAM:** read-only actions only (Describe, Get, List). No write, tag or
  invoke action. `logs:DescribeLogGroups` authorizes against the account's
  log-group list, so it alone carries the log-group wildcard; it returns
  metadata, not log data.
- **Supply chain:** the nine official `@aws-sdk/client-*` packages and their
  shared modules join the Lambda's lockfile, the inventory and the Grype and
  Dependabot scans.
- **Availability:** deleting the user pool now requires switching deletion
  protection off first.
- **New failure mode:** a resource that drifts from a rule makes the runtime
  signal `diverged` and fails the nightly.
- **Cost:** none measurable (about 40 read calls a day).

### Verification plan (post-implementation)

1. The deploy plan changes only the Lambda role policy, the Lambda package and
   the user pool.
2. The next runtime signal carries a passing validation for every new
   component, with divergence `converged`.
3. The SDR shows KSI-MLA-EVC Implemented and no other KSI status change. A
   change in KSI-PIY-GIV would mean a live resource lacks its tags.
4. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-07, for #667, deployed as `a913300`.

1. The apply changed the Lambda role policy, the Lambda package and the user
   pool, whose deletion protection now reads ACTIVE. It also rewrote the
   environment block of two other Lambda functions. That diff predates this
   change: an earlier deploy shows it too.
2. The runtime signal after the deploy carries 24 validations, all passing,
   with divergence `converged` and no regressions.
3. The SDR is built at deploy, before the Lambda's first run, so the SDR of
   `a913300` still used the earlier runtime signal. KSI statuses recomputed
   from the live inputs show KSI-MLA-EVC Implemented (9 passing methods) and
   no other change; KSI-PIY-GIV holds. The deploy of this closure record
   publishes an SDR built from that signal.
4. `make verify-published` passed.
