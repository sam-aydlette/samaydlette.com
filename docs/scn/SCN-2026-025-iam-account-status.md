# SCN-2026-025 — Significant Change Notification & Security Impact Analysis
## Daily live-status checks of IAM, the account and the security services (VDR-TFR-MVX, part 4)

| | |
| --- | --- |
| **SCN ID** | SCN-2026-025 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-11, verified.** |
| **Date initiated** | 2026-12-10 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The daily runtime Lambda gains read-only status checks for IAM principals and
policies, account settings and the security services, and its role gains
read-only IAM actions. That is more than routine-recurring maintenance, so it
is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `infrastructure/lambda/status.js` reads every IAM role, user, group and
    managed policy the inventory lists, including the bootstrap stack's
    (named by convention in `local.bootstrap_iam`), the GitHub OIDC
    provider, the account summary and password policy, and whether Access
    Analyzer, GuardDuty and Security Hub are on.
  - `infrastructure/policy/runtime_status_iam.rego` (13 rules) decides pass or
    fail:
    - trust and policy documents match the inventory's hashes;
    - roles and groups carry exactly the policies the inventory lists;
    - users hold no policy of their own;
    - console users have MFA;
    - the root user has MFA and no access keys;
    - the password policy requires at least 14 characters;
    - the OIDC provider accepts only AWS STS;
    - Access Analyzer, GuardDuty and Security Hub are on.

    A read that fails is unassessed, never a finding.
  - Policy hashes are taken over a normalized document on both sides
    (`scripts/build-ksi-signal.py` and `status.js`), so an equivalent policy
    that AWS formats differently is not drift. Every IAM hash in the inventory
    changes once, at this deploy.
  - KSI mapping (operator-approved): KSI-IAM-ELP, KSI-IAM-APM, KSI-IAM-SNU,
    KSI-CNA-EIS and KSI-SVC-ACM. The checks confirm that state has not changed
    since it was reviewed; they do not re-prove each rule's every nuance
    (operator, 2026-12-08). KSI-IAM-ELP counts only because SCN-2026-026 made
    the operator's standing access read-only first (operator decision,
    2026-12-08). Any status change is proposed after the deploy, from the live
    signal, and decided by the operator.
  - The Lambda gains four AWS SDK clients: IAM, Access Analyzer, GuardDuty and
    Security Hub.
- **Reason:** IAM principals and policies, the OIDC provider and account
  settings were checked for existence and tags only.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **IAM:** read-only actions only (Get, List, Describe), each on the exact
  principal, policy, provider, analyzer, detector or hub. Two account-level
  reads (`GetAccountSummary`, `GetAccountPasswordPolicy`) have no resource ARN
  and return settings, never credentials. No credential, key or secret read.
- **Supply chain:** four official `@aws-sdk/client-*` packages join the
  Lambda's lockfile, the inventory and the Grype and Dependabot scans.
- **Disclosure:** the runtime signal publishes rule results and hashes, never
  policy text, ARNs or account numbers (`tests/test_published_redaction.py`).
- **New failure mode:** an IAM change made outside Terraform, or a principal
  the Lambda cannot read, makes the runtime signal `diverged` and fails the
  nightly. A new bootstrap principal must be added to `local.bootstrap_iam`
  (`tests/test_runtime_status_coverage.py` enforces it).
- **Residual:** the operator's MFA is a 6-digit code (SCN-2026-026), not
  phishing-resistant; the MFA rule checks that MFA exists, not its kind.
- **Cost:** none measurable (a few dozen read calls a day).

### Verification plan (post-implementation)

1. The deploy plan changes only the Lambda role policy and the Lambda
   package, apart from the Lambda environment blocks every deploy rewrites.
2. The next runtime signal carries a passing validation for each new
   component, with divergence `converged`.
3. KSI statuses are recomputed from that signal; any change is proposed to the
   operator, not applied.
4. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-11, for #678, deployed as `5446e93`.

1. The apply was 0 added, 4 changed, 0 destroyed: the Lambda role policy and
   the three Lambda functions (the new runtime package, plus the environment
   block every deploy rewrites), as the plan showed.
2. The runtime signal after the deploy carries 77 validations, all passing,
   with no failed live read and divergence `converged`.
3. KSI statuses recomputed from that signal moved KSI-IAM-ELP, KSI-IAM-APM and
   KSI-CNA-EIS from Not Demonstrated to Implemented. The operator accepted
   ELP and EIS. APM's checks confirm MFA exists, not that it is
   phishing-resistant, so it publishes as Partially Implemented with an
   approved plan (SCN-2026-027, #680). The SDR deployed from `707e79a`
   shows ELP and EIS Implemented and APM Partially Implemented.
4. `make verify-published` passed after both deploys.
