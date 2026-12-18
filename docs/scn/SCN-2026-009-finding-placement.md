# SCN-2026-009 — Significant Change Notification & Security Impact Analysis
## Place every vulnerability finding on an inventory component; the open record for later adaptive changes

| | |
| --- | --- |
| **SCN ID** | SCN-2026-009 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** Initiated 2026-12-02. Adaptive changes joined it through their pull requests until 2026-12-03; from then on each change gets its own record (section 4). |
| **Date initiated** | 2026-12-02 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

SCN-2026-008 was the open record that adaptive changes joined from 2026-11-09
to 2026-12-02. It was verified against its own plan on 2026-12-02 and is
closed; this record takes its place.

## 1. Categorization (SCN-CSO-EVA)

Changes the compliance engine: which component the published vulnerability
report says each finding affects, and what the canonical inventory lists. That
is more than routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource (the account
  component names the existing account);
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** 13 published findings named no inventory component,
  so the trust center could not answer "am I affected?" for them. The
  inventory now records the policies each IAM principal carries, the domains
  the CloudFront distribution serves, and the AWS account itself
  (`aws::account::primary`, in the CI/CD trust-root boundary group). The VDR
  resolves findings against them.
- **Reason:** a finding that lands on no component cannot be traced from an
  agency's question.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No IAM, network or data-flow change. The account ID is
  redacted from every published artifact, as every ARN already is.
- **Scoring unchanged:** the impact rating reads a separate index that this
  change does not touch.
- **Cost:** none.

### Verification plan (post-implementation)

1. The deploy passes every gate, including reconciliation invariant (l) with
   the account component classified.
2. The published VDR names a component for every finding except the
   repository-wide `.checkov.yaml` suppressions.
3. `make verify-published` passes.

## 4. Verification and closure (2026-12-03)

- **This record's own change:** verified live after the deploy of #630 and #631.
  Every published finding names an inventory component except the repository-wide
  `.checkov.yaml` suppressions (13 unplaced findings before, 0 after), the
  account component is on the boundary map, and `make verify-published` passed.
- **Changes that joined it:** #631, #632, #633, #634, #635 and #636, each verified
  in its own pull request. The live check after the last of them (deploy of
  baa1626) passed `verify-published` with every published artifact inside its
  freshness window. #638, which removes the Trust Center's Contact and duplicate
  LinkedIn links, joined last; it deploys with the pull request that closes this
  record and is verified with it.
- **Closed** on 2026-12-03 by the operator's decision that each adaptive or
  transformative change gets its own record, closed when that change is verified,
  as `docs/policies/cm-policy.md` describes. An open record that later changes
  join never finishes, so its notice after finishing (`SCN-ADP-NTF`) could never
  fall due. The next record is SCN-2026-010.
- **Corrected** on 2026-12-18 (operator approved): this record first gave its
  closure as 2026-12-03, the day of the decision above. #638 joined it and merged on
  2026-12-04, and the record says #638 is verified with the deploy that closes it
  (ed61193, 2026-12-04), so the closure is 2026-12-04. The record-agreement check
  (`scripts/check-record-agreement.py`) found the mismatch.

