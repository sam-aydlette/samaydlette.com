# Secure Configuration Guide (FedRAMP 20x SCG)

This guide describes the secure access, configuration, operation, and decommissioning of the **top-level administrative accounts** for the system, per `SCG-CSO-RSC`. It is published publicly (`SCG-CSO-PUB`) and lives in the repository so it is versioned alongside the code (`SCG-ENH-VRH`).

For this system, "top-level administrative accounts" map to two real-world accounts: the AWS root account, and the GitHub repository owner.

GitHub is outside the authorization boundary. The inventory lists it as external components (`ext::github-repo`, `ext::github-oidc`), classified in the external zone of [`docs/boundary/boundary-classification.json`](../boundary/boundary-classification.json). It is covered here because its owner account controls what the pipeline deploys into the boundary, and because the deploy roles trust its OIDC identity.

## 1. AWS root account

**Naming.** The root account is the operator's email address registered against the AWS account holding all production resources.

**Secure access.** MFA enforced with a hardware MFA device. Access is interactive only — there are no API keys generated for root. Sessions are minimal: root is used only for billing, service quotas, and IAM-policy-of-last-resort actions. Deploys run in GitHub Actions through a role assumed with GitHub OIDC, not root, and no long-lived AWS key exists for them.

**Secure configuration.** AWS-default secure settings are kept. CloudTrail is account-wide and management-event logging is enabled. The S3 bucket public-access block is on at the account level.

**Secure operation.** Sessions are short. Any root-level action is recorded in CloudTrail. Routine operations do not use root.

**Decommissioning.** If the operator transfers stewardship of the site, the AWS root account is closed and the domain is transferred per AWS's account-closure procedures. Any IAM user access keys still active are deleted before account closure.

## 2. GitHub repository owner

**Naming.** The operator's GitHub account, which is the owner of the `samaydlette.com` repository.

**Secure access.** MFA enforced with the Duo authenticator app. All pushes to `main` require an authenticated session; `main` has branch protection requiring PR review and OPA-gate passage.

**Secure configuration.** Repository settings: branch protection on `main`; required status checks (OPA gate, build); secret scanning with push protection; Dependabot enabled. GitHub Actions settings: workflow permissions are read-only by default; mutation is granted per-job. No AWS credential is stored as a secret: workflows reach AWS through GitHub OIDC.

**Secure operation.** Two long-lived GitHub tokens are stored as encrypted Actions secrets. Both are credentials for GitHub, outside the boundary, and neither reaches AWS:

- `SILK_REELING_REPO_TOKEN` lets the build check out the app's repository. That code is then deployed into the boundary, so the token sits on the supply-chain path into it.
- `DEPENDABOT_ALERTS_TOKEN` reads Dependabot alerts for the VDR (`GITHUB_TOKEN` cannot).

Everything else uses the workflow's ephemeral `GITHUB_TOKEN` and the OIDC token for AWS and cosign. The two tokens' scopes and expiry are set in GitHub, not in this repository, so nothing here verifies them.

**AWS access.** Workflows assume their AWS roles through GitHub OIDC ([DEC-001](../../data/decisions.json), closed), so there is no AWS access key to rotate.

**Emergency rotation.** If either GitHub token is suspected compromised, it is revoked in GitHub and its secret replaced immediately, and the IR runbook ([`docs/incident-response.md`](../incident-response.md)) is followed.

**Decommissioning.** If the operator transfers stewardship, repository ownership is transferred per GitHub's transfer flow. The two GitHub tokens are revoked before transfer. The AWS roles trust this repository's OIDC identity, so that trust is reviewed after transfer.

## 3. Silk Reeling Mirror app (operator-configured security settings)

Active in production (`create_silk_reeling = true` in the main deploy pipeline; live
since 2026-06-03). The app adds one operator-configured security setting and a fixed
secure-by-default resource baseline. Introduced under
[SCN-2026-001](../scn/SCN-2026-001-silk-reeling.md).

**Operator-created user accounts (the one configurable security setting).** Access to
the app requires an Amazon Cognito user that the operator creates (self-sign-up is off),
with TOTP MFA required, signing in through the Hosted UI with OAuth2 PKCE.

- **Set / remove securely.** The operator adds or removes users in the Cognito user pool; MFA cannot be turned off for a user.
- **Upgrade path (available on request).** SAML/OIDC federation to a customer IdP is offered on request and would move authentication to a `customer-configured` control; not pre-built.

**Fixed secure-by-default baseline (not operator-tunable, recorded here for the SCG inventory).**

- **KMS CMK** with key rotation enabled; an explicit key policy (account root-enable, plus CloudWatch Logs scoped to the app's two log groups).
- **Secrets Manager:** none. The basic-auth credential was removed in Task 3 and the Anthropic API key in SCN-2026-006, so the app role holds no `GetSecretValue`; it keeps `kms:Decrypt` on the one CMK for its encrypted environment.
- **Lambda** runs with that least-privilege role; non-sensitive config only in environment variables; CORS locked to the site origin; the app validates each request's JWT against the Cognito JWKS.
- **API Gateway HTTP API** has a Cognito JWT authorizer on its only route, so no request reaches the Lambda without a token; TLS-only; stage throttling; access logs to CloudWatch.
- **Egress:** no third-party service. The app Lambda's only outbound call is to the Cognito user pool's public JWKS endpoint (TLS) to validate tokens; feedback text is written from the scores in the Lambda. It runs outside a VPC, so this is enforced by code and configuration, not a network control.
- **LLM-written feedback (customer-configurable, off).** The app can have an LLM write its feedback (`SRM_ENABLE_LLM_FEEDBACK=1` plus a provider key). It is disabled in this deployment. Enabling it adds an external interconnection and a secret, so it is a significant change that needs an SCN and SA-9/CA-3 treatment first (see SCN-2026-006).
- **Logs** go to an explicit CloudWatch log group with managed retention.

## What this guide does NOT cover

Apart from the app's user accounts in section 3, this system has no
customer-configurable surface. There are no agency-customer accounts, no per-tenant
settings, no provisioning APIs. The "customer" experience is the public read of the
static site plus the Cognito-gated app — there is otherwise nothing to
configure. The standard SCG content about agency-customer security settings
(`SCG-CSO-RSC` items 2 and 3 — settings operated by top-level administrative accounts on
behalf of customers, and settings operated by privileged accounts) is not-applicable as
scoped.

## Enhanced capabilities (`SCG-ENH-*`)

- **Comparison capability (`SCG-ENH-CMP`):** the runtime KSI emitter is the comparison capability — it reads the live cloud configuration and compares against the deploy-time signal. The drift detection is the SCG comparison.
- **Export capability (`SCG-ENH-EXP`):** all configuration is in Terraform code, fully exportable.
- **Machine-readable guidance (`SCG-ENH-MRG`):** this guide is in markdown; the configuration the guide describes is in `infrastructure/main.tf` (machine-readable Terraform).
- **API capability (`SCG-ENH-API`):** AWS APIs and GitHub APIs are the upstream APIs that govern these accounts; both are fully API-driven.
- **Versioning (`SCG-ENH-VRH`):** maintained in git with full history.

## Secure defaults (`SCG-CSO-SDF`)

All settings ship in their recommended secure state when a resource is first provisioned, because there is no manual provisioning step: every account, key, bucket, and policy is created from version-controlled Terraform with the hardened configuration baked in (S3 public-access block, SSE encryption, TLS 1.2+, mandatory MFA on the Cognito pool, least-privilege IAM, the FSBP account password policy). There is no "default-then-harden" window — the first applied state is the secure state, which is what `SCG-CSO-SDF` (a SHOULD) asks for.

## Public availability

Published at this path within the repository and rendered as part of the public site (`SCG-CSO-PUB`). Linked from [`docs/policies/README.md`](README.md) and from the SDR's per-control records (`rev5_controls`) for the AC and SC families.

> **Effective dates.** The Secure Configuration Guide rules (`SCG-*`) and the Addressing-FedRAMP-Communication rules (`AFC-*`) carry the earliest CR26 deadlines: their grace period ended **2026-07-01**. Each SCG rule's status is in the SDR; AFC is N/A for this unsponsored system (see [`docs/cr26-applicability.md`](../cr26-applicability.md)).
