# SCN-2026-050 — Significant Change Notification & Security Impact Analysis
## The external verifier's notification schema check runs

| | |
| --- | --- |
| **SCN ID** | SCN-2026-050 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-18 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change repairs a check in the external verifier (`scripts/verify-published.sh`),
which the deploy runs after publishing. A change to how published evidence is
verified is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the check that validates each published notification
  against FedRAMP's SCN schema (added under SCN-2026-048) did not compile, so it
  reported a failure on every run, and the deploy of d75bcb3 failed at its last
  step. The check is rewritten without the syntax error, and a test runs it on a
  valid and an invalid notification.
- **Reason:** a verifier check that cannot run proves nothing, and it fails every
  deploy.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Verification strength:** unchanged in intent; the check now does what
  SCN-2026-048 specified. The new test fails without the repair.
- **Published content:** none changes.

### Verification plan (post-implementation)

1. The next deploy succeeds, including the external verifier smoke test.
2. `make -C infrastructure verify-published` passes, with the notification schema
   check reporting PASS.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of 99294f3 (run 50312261321).

1. The deploy succeeded, including the external verifier smoke test.
2. `make -C infrastructure verify-published`, run from that commit, passes, with
   the notification schema check reporting PASS.
