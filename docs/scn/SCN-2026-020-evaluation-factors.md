# SCN-2026-020 — Significant Change Notification & Security Impact Analysis
## Eight evaluation factors reported per finding; VER-EVA-EFA Implemented

| | |
| --- | --- |
| **SCN ID** | SCN-2026-020 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes what the compliance engine reports: each VDR finding gains the eight
evaluation factors VER-EVA-EFA lists, and one rule moves to Implemented. That
is more than routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `scripts/build-vdr-report.py` publishes `evaluation_factors` on every
    finding: criticality, reachability, exploitability, detectability,
    prevalence, privilege, proximate vulnerabilities and known threats, each
    with its value and source.
  - Detectability, prevalence and proximate vulnerabilities are new; the
    others were already used in the rating and are now shown together.
  - VER-EVA-EFA is recorded as Implemented.
- **Reason:** the evaluation used six of the factors without naming them, and
  did not consider detectability or proximate vulnerabilities.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **No gate change:** the factors are reported; the rating and every decision
  are unchanged.
- **Cost:** none. The published VDR grows by one object per finding.

### Verification plan (post-implementation)

1. After the deploy:
   - the published SDR counts one more Implemented rule than before;
   - every finding in the published VDR carries all eight factors;
   - `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-04, for #662. The pull requests were deployed together, as `cf94d49`, on 2026-12-04; the earlier merge's deploy run was cancelled before its deploy job, so this was the first deploy of each.

1. VER-EVA-EFA is Implemented in the published SDR.
2. Every finding in the published VDR carries all eight evaluation factors.
3. `make verify-published` passed.
