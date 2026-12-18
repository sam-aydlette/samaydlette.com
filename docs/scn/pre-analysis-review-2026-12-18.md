# Review of changes merged before the security impact analysis (2026-12-18)

Between the first SCN (2026-06-03) and the security impact analysis (introduced 2026-11-10), a change's SCN type was whatever its pull request declared, and a missing type meant routine recurring. DEC-001's closure date led to a review of that period.

**Method.** Every pull request merged in the period was run through the analysis's triggers as they stand today (`data/sia-questions.json`), against its merged diff. 190 were flagged. Each was then judged by its title, the paths it changed and its description. A change that altered the running system's security (access and IAM, keys and encryption, authentication, the boundary and its headers, logging and monitoring, where state or data is kept, or a new unattended role) is recorded as a retroactive Adaptive SCN; related pull requests share one record. Changes to the compliance engine, gates, evidence, CI reliability, dependencies or content are not recorded as significant changes: under today's analysis many would answer yes to the compliance-engine or pipeline question, so this review applies a narrower test than the analysis does, and says so.

**Approved** by the operator on 2026-12-18 (option C: record the security-material changes, list the rest).

Each retroactive record states that its notice was late. The published evaluation log (`/.well-known/scn-evaluations.json`) shows every change in the period as evaluated by declaration only.

| PR | Merged | Declared | Verdict | Title |
|---|---|---|---|---|
| #82 | 2026-06-03 | none | Recorded earlier (the PR or an SCN record names it) | Draft: gated Silk Reeling Mirror app deployment |
| #93 | 2026-06-13 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Remediation/external review cycle 2 |
| #95 | 2026-06-13 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task 1 (keystone): inventory completeness + fail-closed reconciliation gate |
| #97 | 2026-06-13 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task 1.5 (part 1): unblock deploys — wire suppressions + live-complete inventory |
| #99 | 2026-06-13 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task T: finding triage — Rego engine + binary vulnerability gate |
| #100 | 2026-06-14 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task 1.5 + Task T: finding triage, vuln gate, ZAP ingest, gate-before-publish |
| #102 | 2026-06-15 | none | Recorded earlier: SCN-2026-051 | Task 2 / POAM-001: GitHub OIDC deploy role, retire long-lived access key |
| #103 | 2026-06-15 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task 8 (part 1) / POAM-003,004,008,014,016: false-positive reclassification |
| #106 | 2026-06-15 | none | Recorded earlier: SCN-2026-051 | fix(OIDC/POAM-001): allow the prod-Environment sub so the Deploy job can assume the role |
| #108 | 2026-06-16 | routine | Recorded: SCN-2026-052 | Task 6: customer-CMK at-rest encryption across all Lambda env + log groups (close POAM-011 |
| #112 | 2026-06-16 | routine | Recorded: SCN-2026-052 | Task 6 deploy fix: import at-rest CMK each run + grant deploy role Lambda-env KMS perms |
| #113 | 2026-06-17 | routine | Recorded: SCN-2026-052 | Task 6 follow-up: encrypt the silk-reeling log group at rest (POAM-018) |
| #115 | 2026-06-17 | routine | Recorded: SCN-2026-053 | Task 5 (PR A): sign the runtime KSI signal with KMS (POAM-002) |
| #116 | 2026-06-17 | routine | Recorded: SCN-2026-053 | Task 5 (PR A fix): derive runtime-signing alias from S3_BUCKET instead of a new env var |
| #118 | 2026-06-18 | routine | Recorded: SCN-2026-054 | Task 5 (PR B): enable DNSSEC zone signing (D-3) |
| #121 | 2026-06-18 | routine | Recorded: SCN-2026-054 | Task 5 (PR B fix): KSK caller KMS perms + robust DNSSEC import |
| #122 | 2026-06-18 | routine | Recorded: SCN-2026-055 | Task 7 (PR A): 1-year log retention + API Gateway access logging (POAM-017, POAM-024) |
| #124 | 2026-06-18 | routine | Recorded: SCN-2026-055 | Task 7 (PR A fix): vended-log-delivery perms for API Gateway access logging |
| #125 | 2026-06-18 | routine | Recorded: SCN-2026-055 | Task 7 (PR B): S3 server access logging for the website bucket (POAM-005) |
| #127 | 2026-06-18 | routine | Recorded: SCN-2026-055 | Task 7 (PR B fix): broaden deploy-role read perms on the log bucket (s3:Get*) |
| #128 | 2026-06-18 | routine | Recorded: SCN-2026-056 | Task 8b: remaining infra remediations + FP reclassifications (POAM-006/012/013/015) |
| #129 | 2026-06-18 | adaptive | Recorded earlier: SCN-2026-002 | Task 3 (PR-1): provision Cognito + API Gateway throttling (no cutover yet) |
| #130 | 2026-06-18 | adaptive | Recorded earlier: SCN-2026-002 | Task 3 (PR-2 infra): API Gateway Cognito JWT authorizer + remove Basic Auth (POAM-021/022/ |
| #138 | 2026-06-22 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Task 3 follow-ons: Cognito in canonical inventory; POAM-019 verified manual rotation |
| #142 | 2026-06-23 | none | Recorded: SCN-2026-057 | POAM-025 + account IAM hygiene (Prowler 2026-06-22 triage) |
| #143 | 2026-06-24 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | artifacts: relabel this system's FedRAMP standing to Certified (CR26) |
| #144 | 2026-06-25 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: align the pipeline to the final FedRAMP Consolidated Rules for 2026 |
| #154 | 2026-06-26 | none | Recorded: SCN-2026-058 | Enforce TLS on S3 bucket policies (SC-8/SC-13) |
| #158 | 2026-06-26 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Fix OSCAL POA&M drift; gate parity with docs/poam.md on every build |
| #160 | 2026-06-26 | none | Not significant: CI reliability, no change to what runs or who can act | ci: serialize deploys to stop concurrent applies thrashing the Cognito client |
| #161 | 2026-06-26 | none | Recorded: SCN-2026-059 | Stabilize the Cognito client (pin id) + serve its config to the SPA at runtime |
| #162 | 2026-06-26 | none | Recorded: SCN-2026-059 | Pin the Cognito client id (re-land the stability fix that missed #161) |
| #163 | 2026-06-26 | none | Not significant: CI reliability, no change to what runs or who can act | ci: bound the recurring OIDC/STS credential hang (timeouts + retry) |
| #164 | 2026-06-26 | none | Recorded: SCN-2026-060 | security: self-host KaTeX (drop cdn.jsdelivr.net) + stage strict CSP |
| #165 | 2026-06-26 | none | Recorded: SCN-2026-059 | Publish Silk Reeling Cognito config as a static S3 JSON (reliable client_id delivery) |
| #170 | 2026-06-27 | none | Recorded: SCN-2026-059 | Fix Silk Reeling auth-config publish (output + cp; unblocks deploys) |
| #172 | 2026-06-29 | none | Recorded: SCN-2026-057 | bootstrap: add a reusable read-only IAM group |
| #173 | 2026-06-29 | none | Not significant: brings existing resources or tags into code, no live security change | bootstrap: align compliance-kms Sid with live (state reconcile) |
| #175 | 2026-06-29 | none | Not significant: site content or documentation | content: hold "Shift Left on Reciprocity" paper while it is revised |
| #176 | 2026-06-29 | none | Recorded: SCN-2026-060 | infra(bootstrap): manage the CloudFront distribution as code |
| #177 | 2026-06-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Compliance audit fixes: VDR↔POA&M coverage, KSI signal integrity, per-KSI status, bootstra |
| #179 | 2026-06-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(vdr,poam): give the managed-CloudFront scanner findings a POA&M home |
| #181 | 2026-06-29 | none | Recorded: SCN-2026-060 | infra(bootstrap): security headers + enforcing CSP on the static site (close POAM-031) |
| #182 | 2026-06-29 | none | Not significant: site content or documentation | content: publish the rewritten "Shift Left on Reciprocity" paper |
| #183 | 2026-06-29 | none | Recorded: SCN-2026-061 | ci(supply-chain S1): sign + verify the compiled OPA policy bundle |
| #184 | 2026-06-29 | none | Recorded: SCN-2026-061 | ci(supply-chain S2): SLSA/in-toto provenance attestations per artifact |
| #185 | 2026-06-30 | none | Recorded: SCN-2026-061 | ci(supply-chain S3): consumable inline-DSSE attestations + non-cosign consumer |
| #186 | 2026-06-30 | none | Recorded: SCN-2026-060 | fix(bootstrap): re-land the enforcing CSP into source (code/live drift) |
| #187 | 2026-06-30 | none | Recorded: SCN-2026-062 | infra(bootstrap): provision remote Terraform backend (Task 16, Phase A) |
| #189 | 2026-06-30 | none | Recorded: SCN-2026-062 | infra: cut per-deploy stack over to remote S3 state (Task 16, Phase C-1) |
| #190 | 2026-06-30 | none | Not significant: CI reliability, no change to what runs or who can act | fix(reconcile): exclude Terraform state bucket from the live completeness sweep |
| #192 | 2026-06-30 | none | Not significant: CI reliability, no change to what runs or who can act | infra: skip redundant import steps (Task 16, Phase C-2 — the real speedup) |
| #193 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | vdr: governed resource-level tagging standard (PR-0 of deterministic PAIN) |
| #194 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | vdr: governed PAIN classifier config, wired inert (PR-A) |
| #195 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | vdr: derive PAIN by the CVSS-Environmental method (PR-B) |
| #197 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(vdr): classifier crash on dict global_id (deploy-blocking) |
| #198 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | vdr: resolve LEV by the EPSS union, not a severity proxy (PR-C) |
| #199 | 2026-06-30 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | infra: classification tags + build-time completeness gate (PR-D Part 1) |
| #200 | 2026-07-01 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | reconcile: assert live tags == inventory classification (PR-D Part 2) |
| #202 | 2026-07-01 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: gate deploys on the test suite (pytest + opa test) |
| #203 | 2026-07-01 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | verify: independent verifier for the published evidence (reciprocity handshake) |
| #208 | 2026-07-01 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: prove the external verification path on every deploy (reciprocity smoke test) |
| #210 | 2026-07-09 | none | Not significant: site content or documentation | hygiene: add ruff + mypy to the CI gate, fix the findings (review #4) |
| #218 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(tags): add CostCenter to the access-log bucket (clears failing validation v-0015, KSI- |
| #219 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(signal): baseline narratives match deployed config (DNSSEC on, 365-day CMK log retenti |
| #220 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(ssp): partial-downgrades follow the signal's per-KSI verdict, not a hardcoded map |
| #221 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(runtime): re-validate every inventory bucket, not just the first |
| #222 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(ssp): derive app-authentication dispositions from the inventory (IA-2/IA-8/AC-7/AC-12; |
| #223 | 2026-07-09 | routine-recurring | Not significant: site content or documentation | docs: bring README, POA&M narratives, and architecture decisions up to deployed truth |
| #225 | 2026-07-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | infra(audit): validated multi-region CloudTrail management trail (AU-2/AU-11/AU-12; KSI-ML |
| #227 | 2026-07-09 | routine-recurring | Not significant: CI reliability, no change to what runs or who can act | ci: wait for the terraform state lock instead of failing PR plans |
| #228 | 2026-07-09 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | gate: reconcile invariant (j) — POA&M references in artifacts must resolve |
| #229 | 2026-07-09 | routine-recurring | Not significant: CI reliability, no change to what runs or who can act | ci: lock-timeout on the OPA check's terraform plan (completes the lock fix) |
| #231 | 2026-07-09 | routine-recurring | Recorded earlier: SCN-2026-003 | fix(cloudtrail): disposition the trail's scanner findings; align tags (unblocks deploys) |
| #232 | 2026-07-09 | routine-recurring | Recorded earlier (the PR or an SCN record names it) | chore: SCN-2026-003 verified; lifecycle filter; action pin bumps |
| #239 | 2026-07-15 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | feat(scuba): publish the signed bundle at /.well-known/; verify-before-execute remote mode |
| #241 | 2026-07-17 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | refactor: fail-closed OPA gate — standard plan input, control lineage, scanner-based acces |
| #260 | 2026-08-06 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | runtime: unreadable != failing, and gate deploys on deploy/runtime divergence |
| #261 | 2026-08-06 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: stop the content sync from overwriting the RA-5(6) vuln trend ledger |
| #263 | 2026-08-06 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: stop deleting published evidence mid-deploy, and rebuild the lost RA-5(6) trend histor |
| #267 | 2026-08-06 | none | Not significant: CI reliability, no change to what runs or who can act | ci: cancel a run when a job never gets a runner |
| #268 | 2026-08-07 | none | Not significant: site content or documentation | research: publish what the daily verdict covers, and what it does not |
| #276 | 2026-08-11 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump bridgecrewio/checkov-action from 12.2937.0 to 12.3115.0 |
| #277 | 2026-08-11 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump github/codeql-action/upload-sarif from 4.37.0 to 4.37.6 |
| #278 | 2026-08-11 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump actions/checkout from 7.0.0 to 7.0.1 |
| #280 | 2026-08-10 | none | Not significant: site content or documentation | web: take the two research pieces down while they are rewritten |
| #282 | 2026-08-10 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: scan the compliance Lambda's dependencies, not just Silk Reeling's |
| #283 | 2026-08-10 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | inventory: carry the accessibility scanner as build-time components |
| #289 | 2026-08-10 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: make the compliance gate plan what the deploy actually applies |
| #302 | 2026-08-24 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: disposition the a11y extract-zip advisory and carry it through to the VDR (POA |
| #303 | 2026-08-25 | none | Recorded: SCN-2026-063 | compliance: refresh the published VDR nightly on a least-privilege unattended path |
| #304 | 2026-08-24 | none | Not significant: site content or documentation | research: publish Staying in the Loop at a URL matching its title |
| #305 | 2026-08-25 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | build: add a uniform verification interface (make check) |
| #306 | 2026-08-25 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Remove the local publish path, close the ARN prefix hole in invariant (a), share generator |
| #309 | 2026-08-25 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | build: generate the RSS feed from the article index |
| #312 | 2026-08-25 | none | Not significant: a version change of a tool already in use | deps: sweep the six open dependency bumps into one change |
| #347 | 2026-09-24 | none | Recorded: SCN-2026-064 | infra: allow libsyn podcast audio in the site CSP media-src |
| #349 | 2026-09-24 | none | Not significant: a version change of a tool already in use | deps: sweep the nine open dependabot bumps into one change |
| #350 | 2026-09-24 | none | Recorded: SCN-2026-064 | infra: drop libsyn from the site CSP frame-src |
| #352 | 2026-09-24 | none | Not significant: site content or documentation | content: measure the dashboard's Rev5 Moderate coverage against the baseline |
| #356 | 2026-09-25 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | pipeline: retire the Automated Security Compliance paper and stop checking prose in CI |
| #357 | 2026-09-25 | none | Recorded earlier (the PR or an SCN record names it) | pipeline: run the nightly's live drift check even when the vulnerability gate fails |
| #359 | 2026-09-25 | none | Recorded earlier (the PR or an SCN record names it) | compliance: page the operator when published evidence goes stale |
| #361 | 2026-09-25 | none | Recorded earlier (the PR or an SCN record names it) | infra: let operators manage their own evidence-alert subscription |
| #369 | 2026-09-27 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | pipeline: sign published artifacts in the standard Sigstore bundle format |
| #370 | 2026-09-27 | none | Not significant: a version change of a tool already in use | deps: sweep the seven open dependabot bumps into one change |
| #371 | 2026-09-27 | routine-recurring | Recorded earlier (the PR or an SCN record names it) | compliance: inventory and document the evidence-alerting path (SCN-2026-004) |
| #372 | 2026-09-28 | routine-recurring | Not significant: brings existing resources or tags into code, no live security change | infra: classify the bootstrap stack's resources |
| #373 | 2026-09-28 | routine-recurring | Not significant: site content or documentation | content: generated, interactive boundary map (RAMPART on TAP); drop the homepage re-verifi |
| #374 | 2026-09-28 | adaptive | Recorded earlier (the PR or an SCN record names it) | infra: plan-only CI role for compliance-check (step 1 of 3: take deploy credentials off pu |
| #375 | 2026-09-28 | adaptive | Recorded earlier (the PR or an SCN record names it) | ci: compliance-check assumes the plan-only role (step 2 of 3) |
| #376 | 2026-09-28 | adaptive | Recorded: SCN-2026-065 | infra: make the trust root observable from CI (trust-center PR 1) |
| #377 | 2026-09-28 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: generate the boundary map on every deploy (trust-center PR 2a) |
| #378 | 2026-09-28 | adaptive | Recorded earlier (the PR or an SCN record names it) | infra: the deploy role trusts only the prod environment (step 3 of 3; SCN-2026-005) |
| #379 | 2026-09-28 | routine-recurring | Recorded earlier (the PR or an SCN record names it) | infra: define the operator's state-backend access in code |
| #380 | 2026-09-28 | routine-recurring | Not significant: CI reliability, no change to what runs or who can act | ci: the trust-root plan step must not fail when changes are pending (merge before #379) |
| #381 | 2026-09-28 | none | Recorded: SCN-2026-065 | fix: classify the trust-root components the way the bootstrap stack tags them |
| #382 | 2026-09-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix: the boundary map counts every pending trust-root change |
| #384 | 2026-09-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: generate the trust center's data on every deploy (trust-center PR 2b-i) |
| #385 | 2026-09-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | inventory: add the Anthropic API as an in-boundary external service |
| #386 | 2026-09-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: check the hand-applied settings on every deploy (trust-center PR 2b-ii) |
| #388 | 2026-09-30 | routine-recurring | Recorded: SCN-2026-065 | fix: let the runtime emitter read the Terraform state bucket's configuration |
| #389 | 2026-09-30 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: record who made each risk decision, when, and its annual review (trust-center  |
| #390 | 2026-09-30 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | compliance: the trust center reads the POA&M's decision records |
| #391 | 2026-09-30 | routine-recurring | Not significant: CI reliability, no change to what runs or who can act | ci: show why the accessibility scanner failed, and retry it once |
| #392 | 2026-09-30 | routine-recurring | Not significant: site content or documentation | site: the Trust Center at /trust/, written from an AO's seat (trust-center PR 3) |
| #394 | 2026-10-01 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix: link to /trust/index.html (CloudFront does not serve directory indexes) |
| #397 | 2026-10-02 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | tools: independent corroboration of the boundary map by RAMPART on TAP (trust-center PR 4) |
| #398 | 2026-10-02 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | inventory: add the Terraform state-lock table (found by the TAP corroboration) |
| #399 | 2026-10-02 | routine-recurring | Not significant: site content or documentation | map: draw the connections the TAP corroboration found missing |
| #400 | 2026-10-02 | routine-recurring | Not significant: brings existing resources or tags into code, no live security change | infra: adopt the hand-made DNS records into Terraform |
| #401 | 2026-10-02 | routine-recurring | Not significant: compliance engine, evidence or gate change; no change to the running system's security | boundary: corroboration 2026-10-02 (33 of 33 agree) |
| #411 | 2026-10-05 | none | Not significant: brings existing resources or tags into code, no live security change | infra: classify the CloudFront distribution (boundary map: classification tags incomplete) |
| #412 | 2026-10-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | pipeline: one trust-root snapshot per deploy; a superseded plan is not shown as pending |
| #418 | 2026-10-22 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump actions/download-artifact from 8.0.1 to 8.0.2 |
| #420 | 2026-10-23 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump bridgecrewio/checkov-action from 12.3125.0 to 12.3134.0 |
| #424 | 2026-10-22 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump github/codeql-action/upload-sarif from 4.38.1 to 4.38.3 |
| #425 | 2026-10-20 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | poam: POAM-035 — sprintf-js GHSA-hp3w-g68c-fv3c false positive (unblocks the nightly VDR r |
| #426 | 2026-10-20 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | nightly: refresh after every successful deploy so a fix clears the stale beacon |
| #427 | 2026-10-22 | routine | Not significant: site content or documentation | docs: drop stale "inert" notes on PAIN scoring and the SLA clock |
| #430 | 2026-10-22 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | ci: declare cryptography in the test job's install line |
| #433 | 2026-10-22 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | governance: ownership registry and CSP → CSO → feature → service model |
| #435 | 2026-10-26 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump github/codeql-action/upload-sarif from 4.38.3 to 4.39.0 |
| #436 | 2026-10-26 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump actions/upload-artifact from 7.0.1 to 7.0.2 |
| #437 | 2026-10-23 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | vdr: EPSS likely-exploitable threshold 0.70 -> 0.10, published with its rationale |
| #438 | 2026-10-23 | none | Not significant: site content or documentation | research: publish "Vulnerability Evidence as a Product" (FedRAMP CR26 white paper) |
| #441 | 2026-10-26 | none | Recorded: SCN-2026-064 | infra: security headers for /silk-reeling/*, plus Permissions-Policy, COOP and CORP site-w |
| #442 | 2026-10-26 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump bridgecrewio/checkov-action from 12.3134.0 to 12.3135.0 |
| #448 | 2026-10-26 | none | Recorded: SCN-2026-064 | poam: close POAM-036 (Silk Reeling security headers live) |
| #449 | 2026-10-27 | none | Recorded earlier (the PR or an SCN record names it) | SCN-2026-006: remove the Silk Reeling Anthropic interconnection (POAM-020, POAM-019) |
| #450 | 2026-10-27 | none | Recorded: SCN-2026-064 | infra: site CSP style-src 'self', inline styles moved to stylesheets (POAM-037) |
| #451 | 2026-10-27 | none | Recorded earlier (the PR or an SCN record names it) | poam: close POAM-020, POAM-019 and POAM-037 (SCN-2026-006 implemented) |
| #453 | 2026-10-27 | none | Recorded: SCN-2026-064 | infra: allow MediaPipe tasks-vision 1.1.1 in the Silk Reeling CSP (cutover) |
| #454 | 2026-10-29 | none | Recorded earlier (the PR or an SCN record names it) | poam: open POAM-038 (app Lambda env drift); correct the POAM-020 / SCN-2026-006 record |
| #455 | 2026-10-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | infra: add a recreate trigger for the Silk Reeling app Lambda (POAM-038, step 1 of 2) |
| #458 | 2026-10-29 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | deploy: runtime config check for the Silk Reeling app; close POAM-038 |
| #461 | 2026-11-04 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump github/codeql-action/upload-sarif from 4.39.0 to 4.39.1 |
| #463 | 2026-11-04 | none | Not significant: a version change of a tool already in use | deps(actions)(deps): bump actions/setup-node from 6.4.0 to 7.1.0 |
| #466 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | chore: move the customer configuration baseline tool out of the site |
| #467 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | feat(vdr): remediation timeframes from FedRAMP's pinned machine-readable rules (G10, N-RUL |
| #468 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | fix(gate): enforce literal sprintf formats in Wasm policies (POAM-035) |
| #469 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Trust center: decision-queue options, opening times, per-kind escalation rate (REQ-QUE-1) |
| #473 | 2026-11-03 | none | Recorded earlier (the PR or an SCN record names it) | Governed freshness windows for every /.well-known/ artifact; watchdog covers them all (REQ |
| #477 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Third-party upstream identity, ZAP allowlist status, signed assessor records (N-TPR-1, N-I |
| #479 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Bucket 1: VDR decision engine (T1–T7, POAM-034/035 closure) |
| #480 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Bucket 2: published evidence and trust center (#466, #469, #473) |
| #481 | 2026-11-03 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Bucket 3: inventory third parties, ZAP allowlist, signed assessor records (#477) |
| #484 | 2026-11-04 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | corroborate: independent checks of signatures, provenance, live configuration, signing key |
| #485 | 2026-11-04 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | inventory: derive IAM role and policy text from the trust policy |
| #486 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | gates: governed gate-mode register and known-bad inputs (T8a) |
| #487 | 2026-11-04 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | zap-dast: weekly, and fix the issue query that failed every run |
| #490 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Bucket 4: gates (T8a–T8c: gate modes, G7 detection, conformance results) |
| #492 | 2026-11-05 | none | Recorded: SCN-2026-064 | Send COEP on the static site; link the video instead of embedding it (ZAP 90004-2) |
| #494 | 2026-11-05 | none | Recorded: SCN-2026-064 | Send COEP on the Silk Reeling app too (ZAP 90004-2 on /silk-reeling/) |
| #495 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Retire the OSCAL SSP: control projection, SDR per-control record (CR26) |
| #496 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | CR26 vulnerability reports: VDT, AVI and history in FedRAMP's 2026-06-24 schemas |
| #497 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Keep the AWS account ID out of everything published |
| #498 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Redaction gate: scan what the deploy publishes, not its working directory |
| #499 | 2026-11-05 | none | Not significant: compliance engine, evidence or gate change; no change to the running system's security | Deploy: refresh the runtime signal before the external verifier reads it |
| #500 | 2026-11-05 | none | Recorded earlier (the PR or an SCN record names it) | Correct published claims: directory URLs, logo, VDR counts, policy dates, AC and crypto te |
| #533 | 2026-11-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | CR26 honest baseline: four rule statuses, claims gate, KSI method count (SCN-2026-008) |
| #536 | 2026-11-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | Rule register: cite only decisions that exist (SCN-2026-008) |
| #537 | 2026-11-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | Deploy: publish website files only after every gate (SCN-2026-008) |
| #538 | 2026-11-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | Nightly: sign the status beacon (SCN-2026-008) |
| #539 | 2026-11-09 | adaptive | Recorded earlier (the PR or an SCN record names it) | Verify the beacon and compare statuses (SCN-2026-008) |
| #540 | 2026-11-10 | adaptive | Recorded earlier (the PR or an SCN record names it) | Deploy reads one publish list from the governed freshness config (SCN-2026-008) |
| #541 | 2026-11-10 | adaptive | Recorded earlier (the PR or an SCN record names it) | Verifier checks every signature in the governed publish list (SCN-2026-008) |
| #542 | 2026-11-10 | adaptive | Recorded earlier (the PR or an SCN record names it) | Corroboration accepts signatures from the workflows that publish each artifact (SCN-2026-0 |
| #543 | 2026-11-10 | adaptive | Recorded earlier (the PR or an SCN record names it) | Reproducible Lambda packages; the environment-block plan diff is expected (SCN-2026-008) |
| #544 | 2026-11-10 | adaptive | Recorded earlier (the PR or an SCN record names it) | Security impact analysis decides each change's SCN type (SCN-CSO-EVA, SCN-2026-008) |
