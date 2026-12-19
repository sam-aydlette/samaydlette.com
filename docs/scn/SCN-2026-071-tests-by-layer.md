# SCN-2026-071 — Significant Change Notification & Security Impact Analysis
## Tests and fixtures move into layer folders

| | |
| --- | --- |
| **SCN ID** | SCN-2026-071 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Phase 2a of the layer restructure (SCN-2026-070). The tests and their fixtures
move into `tests/system/`, `tests/package/` and `tests/trust/`, following
`layers.json`. No test changes what it checks.

This phase gets its own SCN because it changes published output. The rule
records, the conformance profile and the gate-mode register cite tests by path,
so the published Security Decision Record and conformance results now carry the
new paths.

It is Adaptive. It is not Transformative:
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - 135 tests, 36 fixture directories and the OPA goldens move into the layer
    folders.
  - Every citation of a test path in the registers, scripts, workflows and
    agent instructions is rewritten to the new path.
  - The gate-mode register's fixture rule accepts `tests/<layer>/fixtures/`.
  - `tests/conftest.py` marks each test with its layer.
  - `make check-system`, `make check-package` and `make check-trust` run one
    layer each, and `make check` runs all three.
- **Reason:** to keep each layer's checks with the layer (design principle 1).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Coverage:** the same 1,917 tests are collected before and after the move.
- **Evidence references:** the rule records' test evidence must still resolve.
  The claims gate fails the build on a reference that doesn't.
- **Not rewritten:** comments in deployed Lambda and CloudFront function code
  keep the old test paths. Editing them would redeploy that code for a comment.
  They are corrected the next time that code changes.

### Verification plan (post-implementation)

1. The deploy's claims gate passes, so every rule's test evidence resolves.
2. The published Security Decision Record cites tests under `tests/<layer>/`,
   and its rule counts are unchanged (56 Implemented, 27 Not Demonstrated).
3. `make -C infrastructure verify-published` passes.
