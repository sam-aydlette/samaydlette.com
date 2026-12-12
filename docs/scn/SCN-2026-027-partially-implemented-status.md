# SCN-2026-027 — Significant Change Notification & Security Impact Analysis
## Partially Implemented: one status for rules and KSIs that a real mechanism covers in part

| | |
| --- | --- |
| **SCN ID** | SCN-2026-027 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-11, verified.** |
| **Date initiated** | 2026-12-11 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The compliance engine gains a fifth status, Partially Implemented, decided by
the same policies and published under the same name in the KSI result, the
rule records, the SDR and the trust center. It changes how status is decided
and published, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - **KSIs** (`policies/compliance/ksi.rego`): Partially Implemented when no
    method fails and either exactly one passes, or an approved entry in
    `data/ksi-applicability.json` says the passing methods test less than the
    KSI asks. The entry gives what is met, what is missing, the plan to
    Implemented and its date (or TBD); it holds the KSI short of Implemented
    until a person removes it. Without an approved plan, the KSI result
    carries a `no-plan` finding.
  - **Rules** (`data/frr-records.json`, `scripts/_frr.py`,
    `policies/compliance/claims.rego`): a Partially Implemented record needs
    evidence that resolves, a `partial` block (met, missing, plan, date or
    TBD) and the operator's approval.
  - **Published:** the SDR uses FedRAMP's own Partially Implemented for both;
    the trust center lists it as a fifth status. CLAUDE.md's proof-of-concept
    latitude names it.
  - First entry: KSI-IAM-APM (operator, 2026-12-11). Its checks prove MFA is
    required for every human sign-in; the KSI asks for passwordless or
    phishing-resistant MFA, and sign-in is TOTP.
- **Reason:** the repo said Not Demonstrated where the SDR said Partially
  Implemented, and KSI-IAM-APM would have published as Implemented although
  its checks test less than the KSI asks. One status everywhere (operator,
  2026-12-11).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Claims:** Partially Implemented is never met. It stays on the FRC-CSX-VVK
  short list, a failing method rules it out, and a rule record needs evidence
  and the operator's approval. Nothing that was Not Demonstrated becomes met.
- **Counts:** KSIs that pass one method move from Not Demonstrated to
  Partially Implemented with no new work; the label now shows the method they
  already had.
- **New failure mode:** a malformed entry or record fails the build
  (fail-closed); a partial KSI with no approved plan is a published finding,
  not a build failure.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy, the published KSI result, SDR and trust center give each
   KSI the same status, and KSI-IAM-APM is Partially Implemented with its plan.
2. Rules that a real mechanism covers in part are proposed to the operator and
   reclassified, each with the operator's approval (a separate change).
3. `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-11, for #680 (deployed as `707e79a`)
and #682 (deployed as `622726a`).

1. After #680 deployed, the trust center and the SDR gave every KSI the same
   status: 13 Implemented, 7 Partially Implemented, 23 Not Demonstrated,
   2 Impractical, 1 Not Applicable (the SDR publishes Not Demonstrated and
   Impractical as Not Implemented, and omits a status for Not Applicable).
   KSI-IAM-APM is Partially Implemented with its approved plan. No KSI is
   Partially Implemented without one.
2. The 26 Not Demonstrated rules that cite evidence were reviewed. The
   operator approved 14 as Partially Implemented, each with what is met, what
   is missing and the plan to Implemented (#682). 11 stay with work already
   queued, and VDR-CSO-FAV stays Not Demonstrated. The SDR and trust center
   deployed from `622726a` show 31 Implemented, 14 Partially Implemented,
   57 Not Demonstrated, 37 Impractical and 15 Not Applicable rules. The 45
   Not Demonstrated rules that cite no evidence are reviewed separately.
3. `make verify-published` passed after both deploys.
