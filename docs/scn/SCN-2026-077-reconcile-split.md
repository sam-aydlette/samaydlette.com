# SCN-2026-077 — Significant Change Notification & Security Impact Analysis
## The reconciliation gate splits into system, package and trust gates

| | |
| --- | --- |
| **SCN ID** | SCN-2026-077 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-21, verified.** |
| **Date initiated** | 2026-12-20 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

This is Phase 6 of the layer restructure (SCN-2026-070). `scripts/reconcile.py`
splits into three gates, one per layer, and each invariant keeps its letter.
The published reconciliation report keeps its shape and its list of
invariants. Phase 6 still gets its own SCN, because published records change
what they cite:
- the conformance results and rule records now cite the moved tests;
- the freshness register now names the report's new generator.

It is Adaptive. It is not Transformative:
- no permission or infrastructure change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - **`scripts/reconcile-system.py` (system layer):**
    - checks (a), live AWS against the collected inventory
      (`build/system/inventory-components.json`);
    - checks (i), the live classification tags.
  - **`scripts/reconcile-package.py` (package layer):**
    - checks (b), (c), (e), (h) and (j);
    - checks (d) for the signal, VDR, SDR and CPO;
    - adds the package half of (a): the KSI signal carries exactly the
      collected inventory.
  - **`scripts/reconcile-trust.py` (trust layer):**
    - checks (d) for the Trust Center page, plus (f) and (l);
    - writes `reconcile-report.json`.
  - **The hand-off:** each gate that passes records which invariants held and
    which it deferred, and the next gate carries that record forward. The
    report is written only when all three gates pass.
  - **Shared code:** `scripts/_reconcile.py` holds what the three gates share.
  - **Callers:**
    - `run-gates.sh reconcile` runs the three gates in order, so the deploy
      workflow does not change.
    - The evidence refresh collects no inventory. It compares live AWS with
      the verified published signal.
    - `verify-published.sh` runs the package and trust gates over the
      published set.
  - **Tests:** they move by layer:
    - `tests/system/test_reconcile_system.py`;
    - `tests/package/test_reconcile_package.py`;
    - `tests/trust/test_reconcile_trust.py`;
    - `tests/trust/test_reconcile_boundary_map.py`.
- **Reason:** each invariant runs in the layer that owns its inputs
  (design principle 1).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Equivalence:** a golden was committed before the split
  (`tests/package/test_reconcile_golden.py`). It covers:
  - the clean fixture;
  - the broken fixture;
  - each invariant's fixture laid over the clean set.

  For each case it records the exit code, the violations and the report. After
  the split all of them are identical, with one exception: the (l) message for
  an unclassified component now says "the boundary classification" instead of
  the register's file path, which keeps the trust gate from naming a
  system-layer file.
- **One check added, so (a) stays end to end:**
  - Before the split, (a) compared live AWS with the signal directly.
  - Now the system gate compares live AWS with the collected inventory, and
    the package gate checks that the signal carries exactly that inventory.
  - (a) holds only when both halves hold.
  - A committed known-bad fixture (a collected resource the signal lacks)
    fails the package gate.
- **Fail closed:**
  - A gate that fails writes no hand-off.
  - The next gate stops without a hand-off.
  - The trust gate writes no report unless all three gates passed.
  - The package gate stops if the system gate checked (a) but the package
    gate was not given the inventory the system gate checked.
- **Order:** the gates run in order and stop at the first that fails. A run
  with violations in more than one layer reports the first layer's
  violations; the next run reports the rest.
- **Gate modes:** each violation's governed mode (`reconcile.a` and the rest)
  is applied as before, by its letter.

### Verification plan (post-implementation)

1. The deploy runs the three gates in order and passes.
2. The published reconciliation report lists the same invariants as held as
   the deploy before it.
3. The evidence refresh after the deploy passes reconciliation against the
   published signal.
4. `make -C infrastructure verify-published` passes.
