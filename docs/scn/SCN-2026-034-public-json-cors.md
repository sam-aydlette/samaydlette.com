# SCN-2026-034 — Significant Change Notification & Security Impact Analysis
## Public JSON readable by web apps on other origins; every FedRAMP document checked from outside

| | |
| --- | --- |
| **SCN ID** | SCN-2026-034 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-14, verified.** |
| **Date initiated** | 2026-12-13 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The CloudFront distribution's response headers change for `/.well-known/*`,
the published decision record's format is corrected, and the external verifier
gains checks, so it is Adaptive.

It is not Transformative:
- no new service, data flow or interconnection; the same public files are
  served from the same distribution, now readable by scripts on other origins;
- no IAM change;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `infrastructure/bootstrap/cloudfront.tf`: a response-headers policy for
    `/.well-known/*` with the site's security headers plus CORS for any origin
    (GET and HEAD, no credentials), and a cache behavior that attaches it. The
    pages keep the site policy and stay same-origin.
  - `scripts/build-sdr.py`: the published SDR names FedRAMP's schema in
    `$schema` and is validated whole before it is written. It previously
    carried the schema only in a repo field, so the published document did not
    validate.
  - `scripts/verify-published.sh`: schema conformance now also covers the CPO,
    SDR and OCR, and a new check (`scripts/check-json-headers.py`) fails unless
    every published JSON file serves CORS, Content-Type application/json and
    nosniff to a request from another origin.
- **Reason:** FedRAMP JSON Schemas (FRC-CSO-JSN) requires schema-valid JSON and
  public JSON usable by web apps on other origins; CORS was missing and the
  published SDR lacked `$schema`. FRC-CSO-JSN moves from Not Demonstrated to
  Implemented (approved by the operator, 2026-12-13).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Exposure:** the files were already public; CORS lets a script on another
  origin read them in a browser. No credentials are allowed, and no page or API
  path is affected. Cross-Origin-Resource-Policy stays same-origin; it governs
  no-cors loads, not CORS fetches.
- **Rollout order:** the bootstrap apply (operator) must precede the deploy:
  the deploy's verifier now fails until CORS is served.
- **Plan noise:** the bootstrap plan also lists two IAM role policies whose
  documents reference the distribution as updated in place, with values known
  after apply; their text does not change.
- **Cost:** none.

### Verification plan (post-implementation)

1. The operator's bootstrap plan shows one new response-headers policy and one
   added cache behavior; after the apply, a request with an Origin header
   receives `Access-Control-Allow-Origin`.
2. The next deploy's external verifier passes, including the new header check
   and schema conformance of the CPO, SDR and OCR.
3. The published trust center and SDR show FRC-CSO-JSN as Implemented.

## 4. Verification and closure

Verified 2026-12-14:

1. The operator's bootstrap plan, run as the MFA-gated operator role, showed one
   new response-headers policy, the distribution updated in place and the two
   IAM role policies with values known after apply. The apply added the policy
   and changed the distribution only (1 added, 1 changed); the role policies'
   values came out identical and were not changed. A request with an Origin
   header then received `Access-Control-Allow-Origin: *` with
   `application/json` and `nosniff` on `/.well-known/` JSON; the pages carry no
   CORS header.
2. The deploy of d75c24b ran the external verifier: the CPO, SDR and OCR
   validate against their FedRAMP schemas and name them, every published JSON
   file (21) serves CORS, `application/json` and `nosniff`; RESULT: PASS.
3. The published trust center (commit d75c24b) and SDR show FRC-CSO-JSN as
   Implemented; the SDR names FedRAMP's schema in `$schema`. Rules 42
   Implemented, 14 Partially Implemented, 43 Not Demonstrated, 38 Impractical,
   17 Not Applicable.
