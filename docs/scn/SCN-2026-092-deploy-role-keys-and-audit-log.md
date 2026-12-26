# SCN-2026-092 — Significant Change Notification & Security Impact Analysis
## The deploy role loses control of the audit log and the encryption keys

| | |
| --- | --- |
| **SCN ID** | SCN-2026-092 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-24 |
| **Approver** | Sam Aydlette — System Owner |

## 1. Categorization (SCN-CSO-EVA)

Narrows existing permissions and locks existing audit records against deletion.

It is not Transformative:
- no new component and no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the deploy role can no longer change the audit trail, its
  bucket's policy or its expiry rules. It can no longer decrypt with a key, change
  who controls one, or delete one. It can no longer create a role, or change a
  role's permissions or trust. Each CloudTrail log file is locked for 365 days from
  delivery. The read-only user can no longer read the Terraform state. The decision
  register now says that risk acceptance here is a mock one, eight more records are
  corrected, and two scanner checks that were switched off by mistake are back on.
- **Reason:** a review of the accepted risks found that four decision records
  (DEC-029, DEC-044, DEC-048 and DEC-049) described these permissions incorrectly,
  and that others gave reasons that were wrong or incomplete.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Deploy role:** a compromised pipeline could have expired the audit log, stopped
  it recording some events, or changed who may use a key. It could also have given
  a function's role any permission, and so made itself an administrator. These
  routes are closed. It can still change the functions' code, including the one that
  signs the runtime evidence, and use the permissions their roles already have. It
  can still let others use the two app keys and the DNS signing key through KMS
  grants.
- **Audit log:** Object Lock runs in governance mode, and no role is given the
  permission to bypass it. The root user can still delete a locked file early, and
  so can the operator role if it first gives itself that permission.
  Files delivered before the lock are not covered.
- **Operator role:** gains one permission, to set the lock on that one bucket. It
  could also shorten the lock for new files.
- **Trade-off:** a later change to the trail, its bucket, a key policy or a
  function's role needs the operator to grant the permission first.

### Verification plan (post-implementation)

1. The operator applies the bootstrap stack. Its plan adds three resources, changes
   two and destroys none.
2. AWS's policy simulator denies the deploy role each removed action, and denies the
   read-only user the Terraform state.
3. The next deploy passes with no change to the trail, the keys or the roles.
4. A CloudTrail log file delivered after the change carries a retention date 365
   days later.
5. The published decision records carry the corrected reasons.
