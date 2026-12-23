# SCN-2026-081 — Significant Change Notification & Security Impact Analysis
## A daily live check of IAM access key age

| | |
| --- | --- |
| **SCN ID** | SCN-2026-081 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Gives the runtime emitter's role one more read-only IAM action, on the three IAM
users it already reads, and adds a live check that can block a deploy.

It is not Transformative:
- no write permission and no access to a key's secret;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The runtime emitter lists each inventoried IAM user's
  access keys once a day and publishes three facts per user in the signed
  settings export: active keys, inactive keys, and the age in days of the oldest
  active key. Two runtime rules, one for the operator's user and one for machine
  users, fail when an active key is older than 90 days or its age is unknown.
  The Secure Configuration Guide gains the setting, version 1.3.0.
- **Reason:** The live checks for secret management covered certificates and KMS
  keys but not IAM access keys, which are long-lived and replaced by hand. The
  operator set the rotation window at 90 days on 2026-12-23.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Detection:** an access key past the window fails the runtime signal within a
  day, is queued in the Trust Center, and stops the next deploy.
- **Least privilege:** `iam:ListAccessKeys` is added to the existing statement
  for the three users. It returns key IDs, status and dates, never a secret.
- **Published content:** key counts and an age per user, never a key ID. The
  guide and the inventory no longer say the corroboration collector's user has
  an access key, because its key is recorded as deleted.
- **What it does not do:** it does not rotate a key.

### Verification plan (post-implementation)

1. The published settings export has `access-key-age` with facts for three users
   and no `access_keys` read error.
2. The published runtime signal is `converged`, or names the overdue user.
3. No access key ID appears in the runtime signal, the settings export or the
   emitter's log.
4. The next evidence nightly's guide comparison reports `access-key-age` as a
   match.
5. `verify-published` passes.
