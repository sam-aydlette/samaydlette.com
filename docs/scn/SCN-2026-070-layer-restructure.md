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
8. The trend ledger's working copy moves to `build/package/`.
9. Shared code becomes a library, `scripts/lib/`, that any layer may import
   and that names no repository path: each caller passes in the registers it
   reads (9a). The scripts then move into layer folders (9b). The registers
   that still cross layers travel in the package bundle in phase 11.
10. A design for a signed package bundle: a manifest of the package
    artifacts, signed by the package layer, so a trust center (or any other
    consumer) only publishes and verifies it. It settles the signer identity,
    how artifacts signed under the old identity keep verifying, and the
    approval model.
    Recorded in `docs/architecture-decisions.md` ("The signed package
    bundle").
11. The deploy and evidence workflows split into system, package and trust
    workflows around that bundle. This needs an operator apply of the bootstrap
    OIDC trust policies. First, the freshness register splits into one
    register per layer (`infrastructure/schemas/freshness-*.json`), with every
    window unchanged; the package manifest carries the system and package
    registers to the trust layer; and the FedRAMP ID moves to
    `data/system-profile.json`.
    The gate-mode register stays one system register; the package gate hands
    the reconciliation checks' modes to the trust gate.
    Before the split, inside the current workflows: only the system layer reads
    Terraform state, and hands the package which component references which;
    the signer identities move to one register, `data/package/signers.json`;
    and reconciliation can run one layer at a time.
    Then the bootstrap stack gains a publish role that can write only the
    published evidence, and the deploy and nightly roles also accept the new
    called workflows, each pinned to its caller. The operator applies this
    just before the workflow split deploys, because the new role raises an
    Access Analyzer finding that needs a decision and the trust changes read
    as drift until a deploy republishes the inventory.
    Then the deploy splits into `system-deploy.yml`, `package-build.yml` and
    `trust-publish.yml`, called in order by `deploy.yml` (SCN-2026-078, which
    covers phase 11's changes to published output). The evidence refresh
    splits after it, in its own PR; the retired signer, the one-time
    re-signing and the old trust entry are then removed. Cutover: 2026-12-22.
    From then on, everything published carries its own layer's signature.
12. A second, minimal trust-publish target consumes the same bundle, as the
    proof that a trust center can be swapped without touching the package
    layer. Shown 2026-12-22 in a local run of a separate trust center; the
    result and its limits are in `docs/architecture-decisions.md`.

The operator re-sequenced phases 8 onward on 2026-12-21: splitting the
workflows before the bundle exists would change every signing identity for
file-level separation alone, while the goal is that a trust center and other
plugins can be swapped with minimal impact.

### Verification plan (post-implementation)

1. Each phase: `make check` passes, and the layer test passes with a shorter
   transitional list.
2. Phases 3–8 and 11: the published artifacts match the committed goldens,
   apart from the time and commit fields.
3. Phase 11: a signing run verifies under the updated identity pins, including
   the corroboration's signature check. Until the cutover, artifacts signed
   before it still verify.
4. Phase 12: the second trust-publish target publishes a bundle that verifies,
   with no change to the package layer.
5. After the last phase, the transitional list in `layers.json` holds only
   entries that the operator has accepted as permanent.

**As of 2026-12-22:** all twelve phases are done, and every item is met except
one part of item 3. The published set verifies under the new signers, but the
independent corroboration last ran on 2026-12-04, before they existed. This
record closes when a corroboration refresh passes its signature check.
