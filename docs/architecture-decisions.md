# Architecture and Operational Decisions

This document records the architectural and operational decisions that satisfy 14 of the in-scope KSI indicators. Each decision is named, justified briefly, and tagged with the KSI it addresses. The shape is loosely modeled on Architectural Decision Records (ADRs).

## Change management procedures (KSI-CMT-RVP)

Change management is GitOps, full stop. Every change to infrastructure or content reaches production through a pull request to `main`, which triggers the OPA gate, the Terraform plan, the apply, the canonical inventory build, the Sigstore signing, and the publish — all visible in the GitHub Actions log.

There is no separate change-management ticketing system because there is no separate change-management team. The PR is the change request, the review (when applicable), and the approval. For solo work, the diff itself serves all three roles.

**Effectiveness review:** monthly, by checking that no commits have reached `main` outside the workflow. The git log makes this trivial; the runtime KSI signal makes drift detectable.

## Ingress and egress restriction (KSI-CNA-RNT)

The system has two ingress paths:

1. **CloudFront → S3** for the static site: the bucket's public access is fully blocked and CloudFront's origin access is restricted via a service-principal policy with a `SourceArn` condition; no other principal can read the bucket directly.
2. **API Gateway → Silk Reeling Lambda** for the gated app: the HTTP API's data routes (`ANY /api/{proxy+}`) require a Cognito JWT authorizer, the stage is throttled (20 req/s, burst 10), and access-logged. This is the only public ingress to compute, added with SCN-2026-001.

Egress: the compliance Lambda calls AWS APIs only. No NAT gateway or network control enforces this: it runs outside a VPC and could reach the internet ([DEC-010](../data/system/decisions.json)). The Silk Reeling Lambda calls no third-party service: it writes feedback text from the scores itself, and its only outbound call is to the Cognito user pool's public signing-key (JWKS) endpoint over TLS. It runs outside a VPC, so that limit is set by its code and configuration, not a network control. The app's optional LLM-written feedback is customer-configurable and disabled in this deployment; the Anthropic interconnection it used was removed under [SCN-2026-006](scn/SCN-2026-006-remove-anthropic-interconnection.md) (formerly POAM-020).

## Traffic flow controls (KSI-CNA-ULN)

The system has three logical paths: viewer→CloudFront→S3 (read-only, all viewers), authenticated user→API Gateway→Silk Reeling Lambda (JWT-gated, throttled), and compliance Lambda→AWS APIs (scoped via IAM). There is no internal east-west traffic to control; the IAM policies on the two Lambda roles and the gateway authorizer are the traffic-flow control mechanisms for the non-public paths.

## DDoS and unwanted-activity protection (KSI-CNA-RVP)

CloudFront includes AWS Shield Standard at no cost; this is the baseline protection. AWS WAF is not used. DEC-007 records it as Impractical (`no-budget`, `one-person`): about $120 a year, and one person to tune it and follow up on what it blocks. The risk is open, and nobody has accepted it. Since the Silk Reeling app was added, the system does have an authentication endpoint and an API — those are protected by API Gateway stage throttling (20 req/s, burst 10), Cognito account lockout, and Shield Standard, which together cover the SC-5 cases at this scale. POAM-023's closure keeps a standing trigger: credential-guessing evidence in the app's logs forces the WAF rate-rule immediately.

**Effectiveness review:** annually (see [`security-review.md`](security-review.md)). If traffic patterns change or the threat profile shifts (e.g., the site starts serving forms or APIs), the WAF decision is revisited.

## High availability (KSI-CNA-OFA)

The system uses single-region AWS managed services (S3, CloudFront, Lambda, ACM, Route 53). CloudFront is global by design. S3 has 11-nines durability within a region. The declared RTO of 21 days (see [`recovery-plan.md`](recovery-plan.md)) accommodates regional failure scenarios; multi-region active-passive was excluded as a cost trade-off (~$300/year). For a personal site, "highly available" is the AWS default; "highly available with regional failover" is overkill.

## Just-in-time authorization (KSI-IAM-JIT)

The Lambda IAM role is fixed-scope, not just-in-time. Rationale: the Lambda has exactly one job (read deploy signal, query S3+CloudFront config, publish runtime signal), exactly one schedule (daily, plus manual invocation for testing), and exactly one trust principal (the EventBridge rule). The benefit JIT is meant to deliver — reduction of standing privilege — is achieved here by reducing scope to the absolute minimum: read-only on three S3 config APIs, read-only on one specific CloudFront distribution, write to one specific S3 key. The role has no human-assumable trust policy.

JIT machinery (e.g., AWS Identity Center session-bound access) would add operational complexity without reducing the effective standing-privilege surface, which is already as small as the Lambda's job admits.

## SIEM-equivalent logging (KSI-MLA-OSM)

CloudWatch Logs is the SIEM equivalent for this system. Sources collected:

- Lambda execution logs (via the Lambda runtime's standard logging integration; 365-day retention, customer-CMK encrypted — POAM-017/018)
- API Gateway access logs for the Silk Reeling HTTP API (same retention and encryption — POAM-024)
- S3 server access logs and CloudFront access logs, delivered to the dedicated locked-down log bucket (POAM-005, C-3; 400-day lifecycle)

- CloudTrail management events (all AWS API activity, including the deploy
  role's), captured by a multi-region trail with log-file validation and
  delivered to a dedicated TLS-only bucket with AU-11 retention tiering
  (12 months active, Deep Archive to 30 months, then expire)

For a small single-account system this is meaningfully a SIEM. Tamper
resistance: log groups are write-once from the producing services, retained
365 days under a customer CMK; the trail's log-file validation makes
after-the-fact tampering detectable; and the deploy role deliberately holds no
`cloudtrail:StopLogging` / `cloudtrail:DeleteTrail`, so the automated pipeline
cannot silence the audit record.

Alerting today is scoped to evidence freshness: the evidence SLA watchdog (`infrastructure/evidence-sla-watchdog.tf`) pages the operator by email when published reporting goes stale or the nightly refresh fails. If the system grew to require true SIEM features (correlation rules, alerting on control-plane events, longer retention), the next step would be Amazon Security Lake or a third-party SIEM ingesting from CloudWatch. Out of scope today.

## Audit log review cadence (KSI-MLA-RVL)

Quarterly. Specifically:

- Review CloudTrail records for any unexpected API calls, especially IAM and CloudFront writes from non-CI principals (capture depth is documented in the SIEM section above)
- Review Lambda execution logs for runtime KSI emitter failures
- Review GitHub Actions workflow run history for unexpected workflow modifications

A no-finding review does not require a commit. Anomalies are recorded in [`security-review.md`](security-review.md) with a date and disposition.

## Log access scoping (KSI-MLA-ALA)

Log access is scoped via AWS IAM. The operator's IAM user holds the CloudWatch Logs read access (through group-attached policies); the OIDC-assumed deploy role can enumerate log groups for reconciliation but not read log events; neither Lambda role can read logs. No other principal exists in the system.

## CISA Secure-by-Design alignment (KSI-PIY-RSD)

This system aligns with CISA Secure-by-Design principles by design and by accident, both:

- **Memory safety:** N/A (no native code; compute is a short-lived Node.js Lambda and a Python 3.13 Lambda)
- **Eliminate default passwords:** No default or shared passwords; the app's Cognito pool enforces a 14-character policy with mandatory TOTP MFA, AWS root requires MFA, CI deploys via ephemeral OIDC role assumption, signing is keyless
- **Single sign-on:** GitHub for repo access, AWS for cloud access
- **Provenance for software components:** the canonical inventory carries PURL, ARN, and content hashes for every component; the deploy chain is signed via Sigstore; the bundle is verifiable against the public Rekor transparency log
- **Vulnerability disclosure:** see [`/.well-known/security.txt`](../website/.well-known/security.txt)
- **Build secure software through a secure SDLC:** policy-as-code OPA gate before every deploy, with a runtime re-validator confirming what was deployed still matches what was claimed

The CISA Secure-by-Design pledge has 7 goals; this system addresses or trivially satisfies all of them by virtue of the technology stack and the deployment discipline.

## Continuous improvement (KSI-SVC-EIS)

Continuous improvement is mechanized through the runtime KSI signal. Drift between the deploy-time signal and the runtime signal is the primary improvement signal. Each detected drift event triggers a fix in the policy or the implementation, recorded in the git log.

The annual security review (see [`security-review.md`](security-review.md)) is the human-layer continuous improvement loop.

## Secret management (KSI-SVC-ASM)

Secrets in scope:

- **Deployer credentials:** none stored. CI deploys via GitHub OIDC role assumption ([DEC-001](../data/system/decisions.json) (formerly POAM-001), closed 2026-06-15); the ephemeral token exists only for the workflow run. The legacy long-lived access keys and their 90-day rotation procedure were retired with the migration.
- **Silk Reeling app:** holds no secrets. Its Anthropic API key was removed with the interconnection (SCN-2026-006). The runtime emitter's SC-12 rotation check still covers any Secrets Manager secret the inventory carries; today there are none.
- **IAM users' access keys:** long-lived, for the operator and the read-only machine users ([DEC-042](../data/system/decisions.json)). The operator replaces them by hand within 90 days; the runtime emitter checks their age daily.
- **TLS certificate:** ACM-managed, auto-rotated by AWS.
- **GitHub PATs:** none in use. All GitHub access uses the workflow's `GITHUB_TOKEN` with workflow-scoped permissions, plus the OIDC token for cosign keyless signing (which is ephemeral).
- **Sigstore signing identity:** ephemeral, generated per-run by Fulcio, never stored anywhere.

The keyless signing chain is the single biggest reduction in secret-management surface area for this system: there is literally no signing key to manage, rotate, or lose.

## Prevent residual risk (KSI-SVC-PRR, mod-only)

Post-deploy verification covers residual-risk inspection. The runtime KSI emitter validates the live state every day and would surface any residual misconfiguration that survived a deploy. CloudFront cache invalidation is part of every deploy to remove residual cached content. S3 versioning preserves prior states for rollback if a deploy introduces unwanted residue.

This indicator is low-risk for this system because the system has nothing to leave behind — no per-customer state, no temporary files, no configuration that should change between customers (because there are no customers in the FedRAMP sense).

## Threat Modeling (NIST SA-11.2)

Token threat model, sized to the system's actual blast radius. Methodology: STRIDE applied informally to each component in the canonical inventory.

**In-scope assets and threat surfaces:**

- The deploy chain: GitHub repository, GitHub Actions runners, the deployer credentials, the cosign signing flow.
- The runtime emitter: the Lambda execution role, the S3 write surface, the CloudFront read path.
- The published artifacts: `/.well-known/ksi-signal.json`, `/.well-known/ksi-signal.bundle`, `/.well-known/security-decision-record.json`, `/.well-known/ksi-signal-runtime.json`, the static site content under `s3://samaydlette.com/`.
- The verification chain: Sigstore Fulcio, Rekor, the GitHub OIDC issuer.

**Top threats considered:**

1. **GitHub repository compromise → arbitrary deploy.** An attacker with write access to `main` can push code that the OPA gate would have to flag. *Mitigations:* GitHub branch protection on `main`, OPA gate evaluating Terraform plan + content + IAM policy on every PR, Sigstore signing chain that records every produced artifact in the public Rekor log, so a signature made outside a known run can be found. Nothing here monitors that log, and a compromised pipeline could sign false evidence.
2. **Deploy-identity compromise → AWS account access.** CI assumes a scoped IAM role via GitHub OIDC ([DEC-001](../data/system/decisions.json) (formerly POAM-001), closed): there are no long-lived deployer keys to leak, and the token is valid only for the workflow run. *Mitigations:* OIDC trust policy scoped to this repository, scoped IAM permissions on the deploy role, GitHub secret scanning with push protection for the few remaining repository secrets (which carry no AWS credentials).
3. **Runtime Lambda compromise → falsified runtime signal.** An attacker with Lambda code-modification access could publish misleading runtime KSI signals. *Mitigations:* tight Lambda IAM (write only to two S3 keys, read-only configuration-metadata access on the inventory's buckets and one CloudFront distribution), drift between deploy-time and runtime signals is detectable from outside, and the runtime signal is signed with a KMS ECC P-256 key (POAM-002, closed) whose public key is published for independent verification.
4. **Sigstore-chain compromise.** A compromise of Fulcio, Rekor, or the GitHub OIDC issuer would invalidate the signing chain. *Mitigations:* none operator-side — these are public infrastructure components with thousands of independent observers; compromise of any one is detectable by anyone running independent verification.
5. **Bucket policy weakening.** A change to the S3 bucket policy or public-access block that re-enabled public read or write. *Mitigations:* OPA gate at deploy time blocks the change; runtime KSI emitter detects the drift within 24 hours.

**Threats accepted as out-of-scope:**

- DDoS at scales beyond AWS Shield Standard (no WAF, DEC-007)
- Side-channel attacks on the underlying AWS infrastructure (inherited from AWS authorization)
- Insider threat on the operator's personal endpoints (operator's laptop is outside system boundary)

**Vulnerability analysis** is automated through the SAST/SCA tools described under SA-11 (Checkov, Dependabot). Annual review of the threat model occurs in [`security-review.md`](security-review.md).

## Communication integrity (KSI-SVC-VCM, mod-only)

Cross-component communications:

- viewer ↔ CloudFront: TLS 1.2+
- CloudFront ↔ S3: TLS within the AWS network, with origin authentication via service principal + SourceArn
- authenticated user ↔ API Gateway ↔ Silk Reeling Lambda: TLS, Cognito JWT verified at the gateway
- Lambda ↔ AWS service APIs: TLS within the AWS network
- CI ↔ AWS APIs: TLS, with an ephemeral OIDC-assumed role scoped via IAM

Authenticity at the application layer: the canonical inventory is signed (KSI-SVC-VRI). Communication integrity at the transport layer is AWS-default TLS. End-to-end signed-message integrity at the application layer beyond the signed signal is not implemented because no application-layer protocol exists between components beyond the standard AWS APIs.

## The signed package bundle (SCN-2026-070, phase 10)

Decided by the operator on 2026-12-21. Phases 11 and 12 build it; until then
the system works as described in the sections above.

**Goal.** A trust center, or any other consumer, can be swapped with minimal
impact. A consumer depends on one versioned, signed package bundle, never on
how or where the package was built.

**The bundle.** The package layer writes its artifacts under `build/package/`
and one manifest. The manifest carries:

- `schema_version`, `signal_id`, `commit` and `built_at`;
- one entry per artifact: its path, sha256, media type, schema name and
  version, and freshness window.

Removing or renaming an artifact, or a breaking change to one artifact's
schema, is a major version of the manifest. The package's own freshness
windows travel in the manifest. Two other things the trust layer reads today
move by changing who owns them, not by adding them to the manifest (operator,
2026-12-21): the freshness register splits, so the package declares windows
for its artifacts and the trust layer keeps windows for its own outputs; and
the offering's identity and its recorded decision move from package data to
system data. The trust layer takes the identity from the signed KSI signal.

The register splits three ways, one per layer, and the manifest carries the
system and package registers whole, so the trust layer reads the upstream
windows from the bundle (operator, 2026-12-22). Two readers need all three
registers and stay as accepted exceptions: the evidence watchdog, which
watches the whole published set, and the rule-citation check, which confirms
that every cited artifact is published. The nightly, through the
same package build, refreshes the manifest entries for the files it republishes and carries the rest forward
after verifying the published manifest, so the served manifest always matches
the served files; the nightly role writes the manifest's two exact keys for
this (operator, 2026-12-21).

**Who signs.** The package layer signs the manifest, which covers every
artifact by hash. Each artifact keeps its own signature, so existing
verifiers keep working. A trust target verifies the manifest and every hash,
and never signs a package file.

Corrected 2026-12-22 (operator): each layer signs what it builds, with its own
workflow identity. This record first said a trust target holds no signing
identity, but a trust target with output of its own (here the Trust Center,
its history, the reconciliation report and `llms.txt`) has to sign it, and the
system layer signs the policy bundle it compiled. A consumer of the package
still pins one identity, the package signer. `data/package/signers.json` lists
them all. The package layer also makes the provenance attestations.

**D1. One signer.** A reusable `package-build.yml`, called by both the
reviewed deploy and the unattended evidence refresh, signs all package output.
The evidence refresh keeps its own narrow role. Only the workflow holding that
role changes. The certificate also records which workflow called the signer,
so a verifier can tell a reviewed deploy from an unattended refresh.

**D2. History is re-signed, after it is verified.** Nearly everything
published is rebuilt and re-signed on every run already. The only frozen
history is the issued OCR. A one-time step in the first run under the new
signer (a script for the issued reports, since deleted; the build steps verify
the histories they carry forward) did three things:

- verifies every published signed file under its current identity, and stops
  if any file does not verify;
- re-signs each file under the new identity;
- updates the OCR issue index's signature hashes.

It ran on 2026-12-22 and was then deleted. The JSON bytes never changed, the original
signatures stay in Sigstore's public transparency log, and the cutover date is
recorded in SCN-2026-070. From then on the retired identity verifies nothing published.

**D3. One approval per deploy.** `deploy.yml`, dispatched on `main`, is the
only workflow that names the `prod` environment. It calls the system, package
and trust workflows. Each AWS role's trust requires both the calling workflow
and the called one. This changes the bootstrap trust policies, which the
operator applies by hand. Before the first deploy relies on one approval,
phase 11 must show that the reviewer approval on the caller covers the jobs
it calls.

**D4. The evidence refresh** calls `package-build.yml` for the vulnerability
reports only, then a trust publish limited to the keys its role may write.

**The proof (phase 12).** A second, minimal trust target publishes the same
bundle with no change to the package layer.

Shown 2026-12-22 with a separate trust center, kept in its own repository and
sharing no code with this one. Given the package from that day's deploy and a
config naming the package signer, it verified the ten files it reads and built
its site, with no change to the package layer. It refused the package when one
file was altered, and when the config named only other signers.

Limits: this was a local run, not a second production site. That trust center
checks each file's own signature and does not read the package manifest, so it
would not notice files taken from different builds.
