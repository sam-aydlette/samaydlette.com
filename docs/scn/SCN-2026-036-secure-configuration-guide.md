# SCN-2026-036 — Significant Change Notification & Security Impact Analysis
## Secure Configuration Guide published as a versioned, machine-readable artifact

| | |
| --- | --- |
| **SCN ID** | SCN-2026-036 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-14, verified.** |
| **Date initiated** | 2026-12-14 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The deploy publishes a new certification-package artifact, and six rule records
change status, so it is Adaptive.

It is not Transformative:
- no infrastructure or IAM change;
- no new tool, feed or data flow;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** `scripts/build-scg.py` builds the Secure Configuration
  Guide from a new register, `data/secure-configuration.json`, and the
  cryptographic modules in `data/cds/offering.json`. It covers the top-level
  administrative and privileged accounts, each security setting with its
  recommended value and the live checks that read it, the modules with their
  CMVP status, and a release history from the register's git log. The deploy
  publishes it, signed, as `/.well-known/secure-configuration-guide.json` and
  `.md`, and the CPO links it. The Markdown guide in `docs/policies/` becomes a
  pointer, with two claims corrected: it said the guide was on the site (it was
  only in the repository), and it called the root-only settings item not
  applicable.
- **Reason:** Recommended Secure Configuration (SCG-CSO-RSC), Public Secure
  Configuration Guidance (SCG-CSO-PUB), Use Instructions (SCG-CSO-AUP),
  Machine-Readable Guidance (SCG-ENH-MRG), Versioning and Release History
  (SCG-ENH-VRH) and Cryptographic Module Documentation (CMU-CSO-CMD) were Not
  Demonstrated.
- **Status:** five rules are proposed Implemented; Machine-Readable Guidance (SCG-ENH-MRG) is proposed Partially Implemented, because the recommended values are prose that a tool cannot compare without a person. The Silk Reeling app's
  data stands in for customer data for the cryptographic-module rules (operator,
  2026-12-14).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Sensitive information:** the guide names roles and Terraform addresses, never
  account IDs, ARNs or emails; the publication gate screens it like every other
  artifact.
- **Cryptographic modules:** one module is confirmed validated (AWS KMS HSM,
  CMVP #4884). The rest are recorded as not confirmed or not validated, which is
  the truth today. Using validated modules (CMU-CSO-UVM) stays Not Demonstrated.
- **Cost:** none.

### Verification plan (post-implementation)

1. The deploy builds, signs and publishes both guide files; verify-published passes.
2. The published CPO's `secureConfigurationGuidance` links the guide.
3. The published SDR shows the five rules Implemented and SCG-ENH-MRG Partially Implemented.

## 4. Verification and closure

Verified 2026-12-14:

1. The deploy of 363709d built, signed and published the guide:
   `secure-configuration-guide.json` (`application/json`), `.md` and `.bundle`
   are served, and the external verifier checked the guide's signature against
   the pinned deploy workflow. RESULT: PASS.
2. The published CPO's `secureConfigurationGuidance` links
   `/.well-known/secure-configuration-guide.md`.
3. The published SDR shows SCG-CSO-RSC, SCG-CSO-PUB, SCG-CSO-AUP, SCG-ENH-VRH and
   CMU-CSO-CMD Implemented and SCG-ENH-MRG Partially Implemented. Rules 47
   Implemented, 15 Partially Implemented, 37 Not Demonstrated, 38 Impractical,
   17 Not Applicable.
