# SCN-2026-030 — Significant Change Notification & Security Impact Analysis
## Sensitive-information screen on everything published

| | |
| --- | --- |
| **SCN ID** | SCN-2026-030 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-12, verified.** |
| **Date initiated** | 2026-12-12 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The publication gate gains a second check and the pipeline gains a pinned
third-party tool (gitleaks), so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- gitleaks runs offline on the CI runner and receives no data from outside it;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** `scripts/check-published-redaction.py`, after its
  AWS account ID check, runs gitleaks with the governed screen in
  `infrastructure/schemas/gitleaks.toml` over exactly the files a workflow is
  about to publish: gitleaks' built-in credential rules, IP addresses and CIDR
  blocks (except `0.0.0.0/0`), and email addresses outside samaydlette.com,
  fedramp.gov and gsa.gov. Any hit, or a screen that did not run, stops the
  publish. gitleaks 8.30.1 is installed by version and SHA-256 in the deploy's
  unit-test and deploy jobs and in the evidence nightly.
- **Reason:** CDS-CSO-RIS and CCM-OCR-LSI ask that published certification
  data hold no information that would likely enable compromise; only account
  IDs were screened (operator, 2026-12-12).
- **Rule records:** CDS-CSO-RIS and CCM-OCR-LSI move from Not Demonstrated to
  Implemented, citing the screen's tests and the pre-publish gate step
  (approved by the operator, 2026-12-12).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Live set:** the screen over the 26 artifacts published on 2026-12-12 found
  nothing after allowing SHA-256 digests under `*_sha256` keys (one built-in
  rule read `key_sha256` as an API key).
- **Supply chain:** one new binary, pinned by version and the release's
  published SHA-256, run with `--redact=100` so a hit never prints the value.
- **New failure mode:** a new artifact field holding an address, an email
  address or a credential-shaped string stops the deploy or nightly until the
  generator abstracts it or the screen's allowlist is changed by decision.
- **Cost:** none.

### Verification plan (post-implementation)

1. The next deploy and evidence nightly install gitleaks and pass the
   publication gate with the screen.
2. `make verify-published` passes.
3. The published trust center and SDR show CDS-CSO-RIS and CCM-OCR-LSI as
   Implemented.

## 4. Verification and closure

Verified 2026-12-12:

1. The deploy of 8c66ccf installed gitleaks 8.30.1 by its pinned SHA-256, and
   the pre-publish gate passed with the screen over 29 artifacts. The evidence
   nightly that followed installed it the same way and passed the gate over the
   8 artifacts it publishes and over the KSI metrics.
2. `make verify-published`: PASS.
3. The published trust center (commit 8c66ccf) and SDR show CDS-CSO-RIS and
   CCM-OCR-LSI as Implemented; rules 38 Implemented, 14 Partially
   Implemented, 47 Not Demonstrated, 38 Impractical, 17 Not Applicable.
