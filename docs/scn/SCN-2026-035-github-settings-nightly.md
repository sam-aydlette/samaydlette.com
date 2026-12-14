# SCN-2026-035 — Significant Change Notification & Security Impact Analysis
## GitHub settings verified by the nightly, not only on deploy

| | |
| --- | --- |
| **SCN ID** | SCN-2026-035 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-14, verified.** |
| **Date initiated** | 2026-12-14 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The unattended evidence nightly gains a check, and a rule record's partial
block changes, so it is Adaptive.

It is not Transformative:
- no infrastructure or IAM change; the nightly's token keeps `contents: read`;
- no new tool, feed or data flow (GitHub's API was already read on every deploy);
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the nightly runs `scripts/run-gates.sh github`
  (`github.settings`), which reads the prod environment's required reviewer,
  the nightly environment's branch policy and main's required checks, and fails
  the run unless each matches its expected value in
  `scripts/check-manual-settings.py`. It runs after the VDR is published, so
  drift opens the run's alert without holding back the refresh. The deploy's
  trust-center check of the same settings is unchanged.
- **Reason:** Persistent Machine Verification and Validation for 20x
  (VDR-TFR-MVX) asks that machine-based resources be verified at least every
  3 days at Class C; the GitHub settings were checked only when something
  deployed.
- **Status:** VDR-TFR-MVX stays Partially Implemented (approved by the
  operator, 2026-12-14). Missing: the settings that need repository admin
  access (Actions permissions; required reviews, force-push and deletion).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Gate mode:** `github.settings` is a pipeline check in block mode (decided
  by the operator, 2026-12-14; review 2027-12-14). Placed after publishing, a
  failure stops nothing from being published; it fails the run, opens a
  `gate-alert` issue for the platform owner, shows `fail` in the status beacon
  and trips the watchdog's last-run-failed alarm.
- **Access:** the job's `GITHUB_TOKEN` with `contents: read`; the endpoints are
  readable without admin access. No new secret.
- **Cost:** none.

### Verification plan (post-implementation)

1. The next evidence nightly after the deploy runs `github.settings` and it
   passes; the status beacon lists it with result `pass`.
2. `make verify-published` passes.
3. The published SDR shows VDR-TFR-MVX as Partially Implemented with the new
   missing and plan text.

## 4. Verification and closure

Verified 2026-12-14:

1. The evidence nightly after the deploy of 23b69d2 ran `github.settings`
   after publishing the VDR, and it passed: the workflow token read the prod
   environment's required reviewer, the nightly environment's branch policy and
   main's required checks. The status beacon lists `github.settings` with
   result `pass`.
2. The deploy of 23b69d2 ran the external verifier; RESULT: PASS.
3. The published SDR shows VDR-TFR-MVX as Partially Implemented with the new
   met, missing and plan text. Rules 42 Implemented, 14 Partially Implemented,
   43 Not Demonstrated, 38 Impractical, 17 Not Applicable (unchanged).
