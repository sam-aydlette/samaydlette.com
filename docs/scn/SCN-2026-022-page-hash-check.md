# SCN-2026-022 — Significant Change Notification & Security Impact Analysis
## Nightly check that published pages match the inventory (VDR-TFR-MVX, part 1)

| | |
| --- | --- |
| **SCN ID** | SCN-2026-022 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-07, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Adds a gate to the unattended nightly workflow: every page the verified
inventory lists is fetched from the live site and its SHA-256 compared with
the inventory. That is more than routine-recurring maintenance, so it is
Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `scripts/check-page-hashes.py` fetches each inventoried page over HTTPS
    and fails on a changed page, a missing page or a malformed entry.
  - `scripts/run-gates.sh pages` runs it; the gate register adds `pages.hash`
    (block, nightly, operator decision 2026-12-04) with a broken fixture.
  - `evidence-nightly.yml` runs it after the VDR is published, so a mismatch
    fails the run and opens its alert without holding back the VDR refresh.
  - VDR-TFR-MVX stays Not Demonstrated; its record lists what is now checked
    and what is still missing.
- **Reason:** pages were hashed at deploy but never checked against what is
  served afterwards.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** The check uses public HTTPS only: no IAM, role or
  network change. The nightly role is unchanged.
- **New failure mode:** a page that differs from the inventory fails the
  nightly run and opens an alert. All 48 live pages matched on 2026-12-04.
- **Cost:** none.

### Verification plan (post-implementation)

1. The next nightly run passes the new step, with every page matching.
2. The published SDR's counts are unchanged.
3. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-07, for #665. It was deployed with #664 as `f3a6252` on 2026-12-07.

1. The nightly run after the deploy passed the new step: all 48 pages match the inventory.
2. The published SDR's counts are unchanged (31 Implemented).
3. `make verify-published` passed.
