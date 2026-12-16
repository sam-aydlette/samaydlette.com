# SCN-2026-040 — Significant Change Notification & Security Impact Analysis
## Every resource records who classified its data and who judged its criticality

| | |
| --- | --- |
| **SCN ID** | SCN-2026-040 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-16, verified.** |
| **Date initiated** | 2026-12-15 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Two tags are added to every resource in both stacks, an in-place change to
production resources, so it is Adaptive.

It is not Transformative:
- tags only; no setting, IAM permission, data flow or interconnection changes;
- no new tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** `DataClassifiedBy = "isso"` and
  `CriticalityJudgedBy = "isso"` join the constant classification tags: the
  main stack's provider `default_tags` (`classification_constant`) and the
  bootstrap stack's `bootstrap_tags`.
- **Reason:** the vulnerability method reads who classified a component's data
  and who judged its criticality, and publishes a missing value as "not
  recorded". The VDR/VER review of 2026-12-15 found them on none of the 42
  declared components. The operator named the role on 2026-12-15: the ISSO.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Change:** tag updates in place on every taggable resource; nothing is
  replaced.
- **Bootstrap stack:** the operator applies it by hand. Until then, the deploy's
  read-only bootstrap plan reports the tag changes as pending.
- **Sensitive information:** a role label, not a personal identifier.

### Verification plan (post-implementation)

1. The deploy's plan shows only tag updates, applied in place.
2. After the operator's bootstrap apply, its plan shows no pending changes.
3. A live read of resource tags shows both tags on the declared components.

## 4. Verification and closure

Verified 2026-12-16:

1. The deploy plans applied only tag updates in place (the main stack through
   the gated deploy; the bootstrap stack by the operator on 2026-12-15).
2. The deploy of 1cefc38 (run 49861102732) planned the bootstrap stack
   read-only and reports it in sync: no pending changes.
3. A live read of resource tags shows `DataClassifiedBy = isso` and
   `CriticalityJudgedBy = isso` on all seven IAM roles across both stacks, all
   four S3 buckets and all three Lambda functions. The published inventory
   records a criticality judge for every Terraform component.
