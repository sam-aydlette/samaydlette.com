# SCN-2026-045 — Significant Change Notification & Security Impact Analysis
## A deploy that cannot read the trust-root state stops

| | |
| --- | --- |
| **SCN ID** | SCN-2026-045 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-17, verified.** |
| **Date initiated** | 2026-12-17 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change alters when the deploy pipeline publishes the canonical inventory:
it now refuses to publish one without the CI/CD trust root. That changes a
security control in the pipeline, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the deploy step that reads the bootstrap stack's state
  fails the run when the state is unreadable, instead of warning. The inventory
  builder fails when the snapshot CI names is missing, empty or unparseable. A
  local run that names no snapshot stays best-effort.
- **Reason:** an unreadable state used to drop the OIDC provider, the CI roles
  and the state backend, the highest-privilege identities, from the signed
  inventory and the boundary map with only a warning. Reconciliation leaves the
  bootstrap stack out of scope, so nothing downstream caught the gap.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Fails closed:** a transient state-read failure now blocks a deploy until it
  is re-run. That is the intended trade.
- **No new access:** the step reads the same state with the same role as before.
- **Published content:** unchanged when the state is readable, which is every
  deploy to date.

### Verification plan (post-implementation)

1. The deploy succeeds and the published inventory still includes the
   bootstrap (CI/CD identity plane) components.
2. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-17:

1. The deploy of e1b6d63 (run 50142638319), the first with this change, read
   the trust-root state and inventoried 38 bootstrap (CI/CD identity plane)
   components, 4 more being already present from the application module.
2. The published inventory after the deploy of 567e84c carries 42 bootstrap
   components, including the OIDC provider and the CI roles.
3. `make -C infrastructure verify-published`, run from 567e84c, passes.
