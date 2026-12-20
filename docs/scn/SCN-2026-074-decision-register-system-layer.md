# SCN-2026-074 — Significant Change Notification & Security Impact Analysis
## The decision register moves to the system layer; the Trust Center reads package output

| | |
| --- | --- |
| **SCN ID** | SCN-2026-074 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Phase 3 of the layer restructure (SCN-2026-070).

- The decision register moves from `data/decisions.json` to
  `data/system/decisions.json`.
- A new package-layer generator, `scripts/build-trust-center-inputs.py`,
  writes the decision log and the other system registers the Trust Center
  shows to `build/package/`.
- The Trust Center builder reads only those files.

This phase gets its own SCN because it changes published output: the Trust
Center, the rule records and the SDR cite the register's new path.

It is Adaptive. It is not Transformative:
- no permission or infrastructure change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - The register moves, and every reference to it is rewritten, except in SCN
    history.
  - `build-trust-center-inputs.py` writes two files:
    - `build/package/decision-log.json`: the register's records and their
      source;
    - `build/package/trust-center-inputs.json`: the apps, the policy exceptions
      and configuration, the policy rules' annotations, the Checkov
      suppressions, the boundary classification, the gate register's check
      names, and each one's source path.
  - The deploy runs it before the Trust Center builder.
  - `verify-published.sh` reads the register at the published commit from
    either path.
- **Reason:** the trust layer reads only package output (design principle 1).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Output:** the Trust Center built from the test inputs is byte-identical
  before and after the split. The published output changes only where it names
  the register's path.
- **Fail closed:** a decision register that doesn't load stops the inputs
  build. It is never passed on as empty.
- **Outside readers:** the RAMPART on TAP boot records read the register from
  GitHub by path. The operator updates them to the new path. The independent
  corroboration's checks are otherwise unchanged.

### Verification plan (post-implementation)

1. The deploy runs `build-trust-center-inputs.py` and the Trust Center builder,
   and reconciliation passes.
2. The published Trust Center cites `data/system/decisions.json`, and its
   decision log has the same records as the register.
3. `make -C infrastructure verify-published` passes, reading the register at
   the published commit.
4. The RAMPART on TAP boot records read the register from its new path.
