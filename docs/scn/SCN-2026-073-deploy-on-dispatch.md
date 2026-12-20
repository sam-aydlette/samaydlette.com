# SCN-2026-073 — Significant Change Notification & Security Impact Analysis
## A deploy is started by hand; a merge runs the checks

| | |
| --- | --- |
| **SCN ID** | SCN-2026-073 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The deploy workflow's `deploy` job now runs only when a person starts the
workflow on `main` (`workflow_dispatch`). A push or merge to `main` still runs
the tests, the OPA compliance check and the security scan. A batch of merges
then ships as one deploy with one `prod` approval. The app build and scan
(the `apps` job) build exactly what the deploy ships, so they run with it.

The evidence refresh that follows a deploy now follows only those started
runs.

It changes when the pipeline deploys, not what it checks or who approves, so
it is Adaptive. It is not Transformative:
- no permission or role change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `deploy-with-opa.yml`: the conditions on the `deploy` and `apps` jobs add
    `github.event_name == 'workflow_dispatch'`.
  - `evidence-nightly.yml`: its post-deploy trigger accepts only completed
    started runs, so a checks-only push run no longer triggers it.
  - CLAUDE.md, the README, two runbooks and the rule records describe the new
    trigger.
- **Reason:** in the last 40 deploy runs, 15 were cancelled so that several
  merges could ship together. Starting a deploy by hand removes those runs and
  their approvals.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Checks:** every push and pull request still runs every pre-deploy check.
- **Approval:** the `prod` approval is unchanged.
- **Evidence age:** evidence may be older between deploys. The twice-daily
  evidence refresh still runs. The evidence watchdog still alerts on any
  artifact past its freshness window.

### Verification plan (post-implementation)

1. After this merges, the push run to `main` runs the checks and skips the
   `deploy` job.
2. A started run (`gh workflow run deploy-with-opa.yml`) reaches the `prod`
   approval, deploys, and `make -C infrastructure verify-published` passes.
3. The evidence refresh runs after that started deploy, and does not run after
   the checks-only push run.
