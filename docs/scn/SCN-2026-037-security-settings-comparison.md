# SCN-2026-037 — Significant Change Notification & Security Impact Analysis
## Live security settings exported and compared with the Secure Configuration Guide

| | |
| --- | --- |
| **SCN ID** | SCN-2026-037 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open.** Closes when the verification plan passes. |
| **Date initiated** | 2026-12-14 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The runtime Lambda publishes a new artifact under a widened write permission,
and the unattended nightly gains a check, so it is Adaptive.

It is not Transformative:
- the IAM change adds one object key to an existing write permission; no new
  service, data flow or interconnection;
- no new tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** every setting in the Secure Configuration Guide gains
  `expected`, a machine-comparable form of its recommendation. The daily runtime
  Lambda reads the published guide and writes the live value of each AWS setting
  it names to `/.well-known/security-settings.json`, signed with the runtime
  signal's KMS key. It reuses the statuses the run already read, so it makes no
  new AWS calls. `scripts/compare-scg.py` compares that export, and the GitHub
  settings, with the guide. The evidence nightly runs it after publishing as
  `scg.compare` (pipeline, block).
- **Reason:** Machine-Readable Guidance (SCG-ENH-MRG) was Partially Implemented
  because its recommendations were prose. Export Capability (SCG-ENH-EXP) and
  Comparison Capability (SCG-ENH-CMP) were Not Demonstrated.
- **Status:** SCG-ENH-MRG is proposed Implemented. SCG-ENH-EXP and SCG-ENH-CMP
  are proposed Partially Implemented: 4 of 17 settings are not observed, and the
  password policy is read only for its minimum length.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **IAM:** the runtime Lambda role's `s3:PutObject` gains one key,
  `.well-known/security-settings.json` (operator-approved, 2026-12-14). No other
  permission changes; the Lambda already reads the bucket.
- **Sensitive information:** the export carries only the facts the guide names
  (booleans, counts, policy hashes, setting values) and inventory component IDs,
  which have the account ID redacted. It carries no tags, names or ARNs.
- **Failure:** an export failure never stops the runtime signal. A missing,
  stale or unverified export fails the nightly's `scg.compare`, which opens the
  run's alert.
- **Cost:** one small S3 object written daily; negligible.

### Verification plan (post-implementation)

1. The deploy applies only the runtime role policy and the Lambda package.
2. The next runtime run publishes a signed `security-settings.json` that names
   every runtime setting.
3. The next evidence nightly runs `scg.compare`, it passes, and the status beacon
   lists it as `pass`.
4. verify-published passes, and the published SDR shows SCG-ENH-MRG Implemented
   and SCG-ENH-EXP and SCG-ENH-CMP Partially Implemented.

## 4. Verification and closure

Not yet verified.
