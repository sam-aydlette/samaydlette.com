# SCN-2026-076 — Significant Change Notification & Security Impact Analysis
## The package aligns on FedRAMP 20x: the Rev5 control mapping is removed

| | |
| --- | --- |
| **SCN ID** | SCN-2026-076 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-21, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The system follows the FedRAMP 20x Class C path. The Rev5-path rules (the
`-CSF-` rules, such as `SDR-CSF-CTF`) don't apply to it, and the repository's
rule scoping already left them out. Even so, the package still published a
Rev5 view built from our own NIST SP 800-53 control projection. The operator
decided on 2026-12-19 to remove it: FedRAMP's own documentation already maps
each KSI to its controls, so keeping a second mapping is overhead.

It is Adaptive, because published output changes. It is not Transformative:
- no infrastructure, permission or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - **Security Decision Record:** `rev5_controls` (one entry per Rev5 control)
    and its Markdown section are removed. `rule_records` keep each KSI's NIST
    SP 800-53 control IDs exactly as FedRAMP's KSI catalog maps them, with no
    status or origination of our own.
  - **KSI metrics:** new daily points no longer carry `controls_in_scope`.
    Points already published keep it.
  - **Trust Center:**
    - the Rev5 Moderate coverage line is removed;
    - the Rev5-path rule citations are removed from the CR26 flow figure;
    - the SDR's description no longer mentions Rev5 controls.

    The CPO and the `llms.txt` map describe the SDR the same way.
  - **Policy annotations:** OPA rules no longer declare `nist_controls`. The
    gate's violation objects no longer carry `control_ids`, which nothing
    published. `scripts/check-policy-annotations.py` now checks KSI lineage
    only:
    - every KSI a rule names is in the catalog;
    - a rule with no KSI names its other framework;
    - a rule with a KSI declares its resource types.
  - **Removed:**
    - the control projection `scripts/_controls.py` and its tests;
    - the vendored Rev5 Moderate baseline (`data/profiles/`) and the
      component definition (`data/component-definitions/`);
    - the projection helpers in `scripts/_common.py`.
  - **Method profile:** conformance test T30 ("findings opened from Rev5
    control status changes") becomes Not Applicable: the system keeps no Rev5
    control statuses, so its trigger can't happen (operator decision,
    2026-12-19).
  - **Boundary page:** the "POA&M cross-references" paragraph on the
    authorization boundary page now names the decision records (DEC-001,
    DEC-020) and their former POA&M IDs.
- **Reason:** align on FedRAMP 20x. A Rev5 view of a 20x system is a mapping
  FedRAMP already publishes.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Controls:** no control's implementation changes. KSI statuses come from the
  KSI methods (`scripts/_ksi_methods.py`), not from the projection, so no
  status moves.
- **Gates:**
  - The policy annotation gate keeps every check except the one that compared
    a rule's declared controls with its KSIs' controls. That check has nothing
    left to compare, because rules no longer declare controls.
  - Its committed known-bad fixture (a rule with KSIs but no resource types)
    still fails it.
  - Every other gate is unchanged.
- **Policy bundle:** the OPA policy bundle's hash changes, because annotations
  and one field of the violation object change. The deploy signs and verifies
  it as before, and the runtime emitter runs the same rules.
- **History:** published SDRs and KSI metric points keep what they recorded.
  Only new builds drop the Rev5 fields.

### Verification plan (post-implementation)

1. The deploy passes. The published SDR validates against FedRAMP's schema and
   carries no `rev5_controls`. Its rule records list FedRAMP's control IDs
   only.
2. The published Trust Center carries no Rev5 coverage line or figure.
3. Today's KSI metric point has no `controls_in_scope`, and earlier points are
   unchanged.
4. `make -C infrastructure verify-published` passes.
