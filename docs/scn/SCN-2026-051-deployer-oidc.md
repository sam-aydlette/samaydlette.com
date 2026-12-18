# SCN-2026-051 — Significant Change Notification & Security Impact Analysis
## CI deploys through GitHub OIDC; the deployer's long-lived access keys are retired

| | |
| --- | --- |
| **SCN ID** | SCN-2026-051 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-06-15, verified.** |
| **Date initiated** | 2026-06-15 |
| **Recorded** | 2026-12-18, retroactively |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 0. Recorded late

This change merged on 2026-06-15 (#102, with the trust fix in #106) and was never
recorded as a significant change. The security impact analysis did not exist yet, the
pull requests declared no SCN type, and the policy then treated a missing type as
routine recurring. The gap was found on 2026-12-18, while comparing DEC-001's closure
date with the git history. The Adaptive Change notification deadline (SCN-ADP-NTF:
10 business days after the change finished) was missed by about six months. The
first notification is the one published with this record.

## 1. Categorization (SCN-CSO-EVA)

The change replaced how CI authenticates to AWS: a stored IAM user access key gave
way to a role assumed through GitHub OIDC, with a new OIDC identity provider and
deploy role. That is an access and identity change, so it is Adaptive.

It is not Transformative:
- the cloud provider, region and service model are unchanged;
- no customer-facing authentication changes;
- no new external party: the GitHub Actions OIDC token issuer (`ext::github-oidc` in
  `data/third-party-components.json`) was already in use for keyless signing since
  2026-05-07; what is new is that AWS IAM trusts it, through a new identity provider
  and deploy role;
- no federal data, no class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** CI assumes a scoped deploy role through GitHub OIDC; the
  token exists only for the workflow run. The IAM user, its access keys and the two
  repository secrets that held them were deleted.
- **Reason:** remediate POAM-001 (now DEC-001): long-lived deployer keys stay valid
  until rotated if they leak.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Access:** the deploy role's trust policy limits the OIDC subject to this
  repository; the role's permissions are the deployer's, not wider.
- **Credentials:** no stored deployer credential remains to leak or rotate.

## 4. Verification and closure

Verified 2026-12-18:

1. Every deploy since #106 has authenticated through OIDC role assumption; the
   workflows hold no AWS access-key inputs.
2. The legacy IAM user does not exist.
3. Neither repository secret that held its keys exists, at repository or
   environment level.
