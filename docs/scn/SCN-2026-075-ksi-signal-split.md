# SCN-2026-075 — Significant Change Notification & Security Impact Analysis
## The KSI signal's builder splits into inventory collection and signal derivation

| | |
| --- | --- |
| **SCN ID** | SCN-2026-075 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Phase 4 of the layer restructure (SCN-2026-070). `scripts/build-ksi-signal.py` splits into two scripts:

- `scripts/collect-inventory.py` (system layer) collects the components into
  `build/system/inventory-components.json`.
- `scripts/build-ksi-signal.py` (package layer) joins them with the
  validations, KSI statuses and provenance into the signal.

The signal itself is unchanged. This phase still gets its own SCN because two
published registers change their citation strings:

- the third-party component records;
- the CBOM's hashing source.

Both now cite the script that does the work. It is Adaptive. It is not
Transformative:
- no permission or infrastructure change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - The collection functions and the collection half of `main()` move,
    unchanged, to `collect-inventory.py`.
  - `build-ksi-signal.py` keeps:
    - the validation joiner;
    - the KSI status block;
    - the provenance and the signal envelope.

    It reads the collector's Terraform-type vocabulary from the collector, so
    the two can't disagree.
  - The deploy and `make -C infrastructure build-ksi-signal` run both, in order.
  - The attested builder of `ksi-signal.json` stays `scripts/build-ksi-signal.py`.
- **Reason:** the package layer derives; the system layer collects
  (design principle 4).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Output:** before the split, an end-to-end golden of the signal was
  committed. It covers:
  - frozen Terraform and bootstrap state, a lockfile, an SBOM, HTML;
  - the validations, the catalog, the app manifest and the third-party
    register;
  - a fixed clock, signal ID and CI identity.

  After the split, the signal is byte-identical (with each KSI's
  `component_refs` compared in sorted order; see below).
- **Redaction:** the collected components file is unredacted, as the
  components were in memory before. It is not published. The signal is
  redacted when it is built, as before, and the publication gate still scans it.
- **Fail closed:** the signal builder stops when the collected inventory is
  missing or unreadable. It never builds a signal with no components.
- **Known ordering:** each KSI's `evidence.component_refs` is listed by
  iterating a set, so its order varies between builds. This was already the
  case before the split, and the split doesn't change it.

### Verification plan (post-implementation)

1. The deploy runs both steps, and reconciliation passes.
2. The published signal's component, validation and KSI counts match the deploy
   before it, apart from changes in the inventory itself.
3. The SLSA attestation for `ksi-signal.json` verifies, naming
   `scripts/build-ksi-signal.py`.
4. The published third-party records and CBOM cite `scripts/collect-inventory.py`.
