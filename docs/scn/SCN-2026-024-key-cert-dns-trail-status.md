# SCN-2026-024 — Significant Change Notification & Security Impact Analysis
## Daily live-status checks of keys, the certificate, DNSSEC and the audit trail (VDR-TFR-MVX, part 3)

| | |
| --- | --- |
| **SCN ID** | SCN-2026-024 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-08, verified.** |
| **Date initiated** | 2026-12-07 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The daily runtime Lambda gains read-only status checks for four more
resource types, and its role gains read-only actions. That is more than
routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `infrastructure/lambda/status.js` reads the live state of every KMS key,
    the ACM certificate, the hosted zone's DNSSEC signing and the CloudTrail
    trail the inventory lists.
  - `infrastructure/policy/runtime_status_security.rego` (11 rules) decides
    pass or fail. A read that fails is unassessed, never a finding; a missing
    key age or certificate expiry fails closed.
  - An asymmetric signing key fails once it is older than 365 days, because
    KMS cannot rotate it (operator decision, 2026-12-07). The runtime signing
    key and the DNSSEC key-signing key date from 2026-06, so this rule fails
    in 2027-06 unless they are replaced; replacing the DNSSEC key also needs
    the registrar's DS record changed by hand.
  - KSI mapping (operator-approved, 2026-12-07): KSI-SVC-ASM for the key and
    certificate rules, KSI-SVC-SIN for DNSSEC, KSI-MLA-EVC for the trail's
    logging, delivery and region coverage, and KSI-MLA-OSM for log file
    validation. KSI-SVC-ASM moves from Not Demonstrated to Implemented under
    the existing KSI decision rule; the operator accepted that because the
    signing-key cryptoperiod rule covers the keys KMS cannot rotate. KSI-MLA-LET
    deliberately gets no trail rule: it calls for a maintained list of logged
    event types, which does not exist.
  - The Lambda gains three AWS SDK clients, for ACM, Route 53 and CloudTrail
    (operator-approved, 2026-12-07), and read-only IAM actions on each
    resource by exact ARN.
- **Reason:** these resources were checked for existence and tags only.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **IAM:** read-only actions only (Describe, Get, List), each on the exact
  resource. No key use, write, tag or invoke action.
- **Supply chain:** three official `@aws-sdk/client-*` packages and one
  shared module join the Lambda's lockfile, the inventory and the Grype and
  Dependabot scans. No existing package version changes.
- **New failure mode:** a resource that drifts from a rule makes the runtime
  signal `diverged` and fails the nightly. The signing-key rule will do so on
  a known date unless the keys are replaced first.
- **Cost:** none measurable (about 15 read calls a day).

### Verification plan (post-implementation)

1. The deploy plan changes only the Lambda role policy and the Lambda
   package, apart from the two Lambda environment blocks every deploy
   rewrites.
2. The next runtime signal carries a passing validation for each of the
   seven new components, with divergence `converged`.
3. KSI statuses recomputed from that signal change only KSI-SVC-ASM, to
   Implemented. The SDR built at the next deploy shows it.
4. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-08, for #669, deployed as `672ee72`.

1. The apply changed the Lambda role policy and the Lambda package. It also
   rewrote the environment block of two other Lambda functions, the diff every
   deploy shows.
2. The runtime signal after the deploy carries 31 validations, all passing,
   including one for each of the seven new components (four keys, the
   certificate, the zone and the trail), with divergence `converged`.
3. KSI statuses recomputed from the live inputs change only KSI-SVC-ASM, from
   Not Demonstrated to Implemented (6 passing methods). Passing-method counts
   also rise for KSI-MLA-EVC, KSI-MLA-OSM and KSI-SVC-SIN with no status change.
   The deploy of this closure record publishes an SDR built from that signal.
4. `make verify-published` passed.
