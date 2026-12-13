# SCN-2026-031 — Significant Change Notification & Security Impact Analysis
## Known Exploited Vulnerabilities stop the deploy before apply

| | |
| --- | --- |
| **SCN ID** | SCN-2026-031 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-12, verified.** |
| **Date initiated** | 2026-12-12 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The deploy gains a blocking gate before `terraform apply`, and a rule record
changes status, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- no new tool or feed: the gate reads the KEV catalog and Grype scans the
  deploy already fetches before apply;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** `scripts/kev-preapply-gate.py`, run by the deploy's
  pre-apply stage as `preapply.kev` (G1, block), matches the Grype scan of every
  tree in the app manifest against the CISA KEV catalog. A match, including a
  CVE Grype relates to a GHSA match, or an input it cannot read, stops the
  deploy before anything is applied. A decision record does not clear it, as
  with `vdr.kev`.
- **Reason:** VDR-CSO-AKE asks that nothing be deployed with a Known Exploited
  Vulnerability. `vdr.kev` blocked KEVs only after apply and in the nightly,
  when a vulnerable package was already live. VDR-CSO-AKE moves from Not
  Demonstrated to Implemented (approved by the operator, 2026-12-12).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Live set:** the gate over the four Grype scans of the deploy of 8c66ccf and
  the KEV catalog released 2026-12-11 passed (no match).
- **New failure mode:** a package in a deployed tree that CISA adds to the
  catalog stops the next deploy until it is upgraded. `vdr.kev` already stopped
  publication in that case; the deploy now stops earlier.
- **Not covered:** AWS-managed Lambda runtimes are outside the scans; Amazon
  Inspector scans the functions once they exist.
- **Cost:** none.

### Verification plan (post-implementation)

1. The next deploy's pre-apply stage runs `preapply.kev` and passes before
   `terraform apply`.
2. `make verify-published` passes.
3. The published trust center and SDR show VDR-CSO-AKE as Implemented.

## 4. Verification and closure

Verified 2026-12-12:

1. The deploy of 1151fa5 ran `preapply.kev` in its pre-apply stage, before
   `terraform apply`: no Known Exploited Vulnerability in its 4 scans, and the
   stage passed.
2. `make verify-published`: PASS.
3. The published trust center (commit 1151fa5) and SDR show VDR-CSO-AKE as
   Implemented; rules 39 Implemented, 14 Partially Implemented, 46 Not
   Demonstrated, 38 Impractical, 17 Not Applicable.
