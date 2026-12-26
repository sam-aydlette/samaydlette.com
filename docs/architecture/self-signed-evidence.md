# Why trust evidence the pipeline signs itself?

**Short answer:** a signature proves which workflow produced a file and that nobody changed it since. It does not prove
the contents are true. This system narrows who can sign, and checks the claims against other sources.

Related: Validating Resource Integrity (KSI-SVC-VRI), Evaluating Configurations (KSI-MLA-EVC).

This page explains a design. It does not say the KSIs are met: their current status, including any gap, is in the
[Security Decision Record](https://samaydlette.com/.well-known/security-decision-record.json).

## The choice

- **The signer holds no cloud credentials.** `package-build.yml` builds and signs the package; no AWS role trusts it.
  `trust-publish.yml` verifies the package, then publishes it with a role that can only write evidence.
- **Each layer signs what it builds.** The system, package and trust workflows have separate identities, listed in
  `data/package/signers.json`. A reader pins the one they rely on.
- **Signing is keyless.** Sigstore issues a short-lived certificate naming the workflow, and logs the signature
  publicly. There is no signing key to steal.
- **The daily live check signs with a different identity.** A Lambda reads AWS itself and signs with a KMS key. The key
  policy denies signing to every other principal.
- **A separate tool compares.** `tools/boundary-map/corroborate.py` reads AWS and GitHub with its own read-only
  credentials and checks the published claims. The operator runs it at least every 30 days.

## The alternatives

| Option | Why not here |
| --- | --- |
| A stored signing key | It has to be protected and rotated, and it doesn't say which workflow used it |
| One identity for everything | One compromised job could sign any claim |
| An independent assessor | The real answer to "who checks the checker"; one person with no budget can't supply it |

## What this does not protect against

- **Someone who controls `main` can sign false evidence.** The signature would verify. A deploy still needs the
  operator's approval, but the evidence refresh runs with no reviewer.
- **A compromised deploy could falsify the daily live check too.** The deploy ships that check's code and
  policy and can change its signing key's policy. The separate key doesn't protect against a compromised deploy.
- **Nothing monitors the public log** for signatures nobody expected.
- **One operator controls every source**: the pipeline, the live check and the comparison tool. They are separate
  mechanisms, not independent parties.
- An outsider can verify signatures and consistency, but not live AWS state (`docs/verification.md`).

## When this would be wrong for you

- **An agency relies on the evidence.** You need an assessor who doesn't report to the team being assessed.
- **Several people can merge to `main`.** Require a second reviewer for workflows, generators and policies.
- **Your signing job also deploys.** Separate them first; signing adds little when one job can change both the system
  and its evidence.
- **Your repository or workflow names are confidential.** Keyless signing writes them to a public log.

## See it

`.github/workflows/package-build.yml`, `infrastructure/bootstrap/publish-role.tf`, `infrastructure/policy/kms.rego`,
`docs/verification.md`, and "The signed package bundle" in `docs/architecture-decisions.md`.
