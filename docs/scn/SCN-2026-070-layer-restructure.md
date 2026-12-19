# SCN-2026-070 — Significant Change Notification & Security Impact Analysis
## Layer restructure: system → package → trust

| | |
| --- | --- |
| **SCN ID** | SCN-2026-070 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The restructure reorganizes the pipeline into three layers with a one-way data
flow. The system layer covers the site, apps, infrastructure, controls,
scanners and the decision register. The package layer covers the FedRAMP
files. The trust layer covers signing, publishing, the Trust Center and
independent corroboration.

It changes how the pipeline is organized and checked, not what it enforces or
reports, so it is Adaptive.

It is not Transformative:
- no new external party;
- no federal data;
- no customer-responsibility or class change.

A phase that changes published output gets its own SCN.

## 2. Required information (SCN-CSO-INF)

- **Short description:** every tracked file is labeled with one layer in
  `layers.json`, and a test keeps the labels complete and stops references
  against the flow. Later phases split the files that hold more than one layer,
  move the tests and scripts into layer folders, and split the deploy workflow.
- **Reason:** to keep the system, the FedRAMP package and the trust surface
  separable, so one can change or be replaced without breaking the others
  (design principle 1).
- **Customer impact:** none. There are no agency customers.

## 3. Phases

Each phase is one PR, with its own plan approved before work starts.

1. Labels and the layer test; no file moves.
2. Tests into layer folders, with committed fixture-based goldens for the
   package artifacts.
3. The decision register moves to `data/system/decisions.json`. The package
   emits a decision log, and the Trust Center reads that log instead of the
   register.
4. `build-ksi-signal.py` splits into inventory collection (system) and the KSI
   signal (package).
5. `build-vdr-report.py` splits into finding collection (system) and the
   report, which applies the decisions (package).
6. `reconcile.py` splits into three gates, keeping the invariant letters.
7. The watchdog is renamed `evidence-sla-watchdog` and labeled trust.
8. The deploy workflow splits into reusable system, package and trust
   workflows. This needs an operator apply of the bootstrap OIDC trust policies.
9. The scripts move into layer folders.

### Verification plan (post-implementation)

1. Each phase: `make check` passes, and the layer test passes with a shorter
   transitional list.
2. Phases 3–8: the published artifacts match the committed goldens, apart from
   the time and commit fields.
3. Phase 8: a signing run verifies under the updated identity pins, including
   the corroboration's signature check.
4. After the last phase, the transitional list in `layers.json` holds only
   entries that the operator has accepted as permanent.
