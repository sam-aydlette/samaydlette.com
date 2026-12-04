# SCN-2026-010 — Significant Change Notification & Security Impact Analysis
## The Trust Center reads on a phone and draws the boundary map again; one command refreshes the corroboration

| | |
| --- | --- |
| **SCN ID** | SCN-2026-010 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-03 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

One approved change, delivered in two pull requests. It is the first record
under the operator's 2026-12-03 decision that each change gets its own record,
closed when that change is verified (SCN-2026-009, section 4).

## 1. Categorization (SCN-CSO-EVA)

Changes the Trust Center's presentation and the operator-run tool that produces
the independent corroboration. That is more than routine-recurring maintenance,
so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - Pull request 1, the page: narrow-screen layout fixes; the interactive
    boundary map, drawn from the signed `boundary-map.json`, back in the
    authorization-boundary panel; a tab that returns after 10 minutes reloads.
  - Pull request 2, the refresh: `tools/boundary-map/refresh-corroboration.sh`
    runs the monthly corroboration and opens its pull request, and
    `corroborate.py --collect` runs each TAP collector with its run
    configuration from the session's boot record.
- **Reason:**
  - On a phone the page ran off the screen.
  - A restored phone tab showed the corroboration as about to lapse after it
    had been refreshed.
  - The interactive map was dropped when the Trust Center was rebuilt (#629).
  - The 30-day corroboration, mandatory for this system though not a 20x
    requirement, took a dozen manual steps.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** The map's script and stylesheet and the vendored
  Cytoscape are already served for the authorization-boundary page, same-origin
  under the existing `script-src 'self'` and `style-src 'self'`.
- **The refresh** runs on the operator's machine, with TAP's existing read-only
  credentials. It reads the run-configuration ids from the local boot record and
  never stores them in the repository. A missing, ambiguous or malformed
  configuration stops it. The pull request it opens carries only the report, and
  its description passes `scripts/sia.py` before it is pushed.
- **No gate, IAM, network or data-flow change.**
- **Cost:** none.

### Verification plan (post-implementation)

1. After pull request 1 deploys: the live `/trust/` at 360, 390 and 430px has
   nothing running off the screen, the map draws, the rendered-page
   accessibility gate passes, and `make verify-published` passes.
2. After pull request 2 deploys: the next corroboration refresh runs with the
   new command, and its pull request and deploy publish a report inside its
   window.

## 4. Verification and closure

Both steps of the verification plan passed on 2026-12-04.

1. **The page** (#639, with #637 and #638, deployed as `ed61193`):
   - the live `/trust/` at 360, 390, 430 and 1280px has nothing running off
     the screen and no console errors, and the interactive map draws;
   - the rendered-page accessibility gate passed in the deploy;
   - `make verify-published` passed, with all 26 published artifacts inside
     their freshness windows.
2. **The refresh** (#640):
   - `tools/boundary-map/refresh-corroboration.sh` ran from `main` against the
     live account and opened #641, which agrees on every section;
   - #641 was deployed, and the published corroboration is inside its 30-day
     window;
   - `make verify-published` passed again.

The end-to-end test before #640 merged found that later runs recorded what TAP
re-observed unchanged as `observe` events, which the comparison did not count.
#640 fixed that before it merged.
