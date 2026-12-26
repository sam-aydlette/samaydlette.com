# Significant Change Notification (SCN) records

This directory holds the system's FedRAMP 20x Significant Change Notification records,
per the SCN rules in the CR26 corpus (`providers/20x/rules/significant-change-notification.md`).

## Contents

- **[`scn-register.csv`](scn-register.csv)** — the machine-readable **and** human-readable
  SCN register (`SCN-CSO-HRM`). One row per significant change, carrying the
  `SCN-CSO-INF` required fields. CSV is the format the FedRAMP SCN beta used to satisfy
  both readability requirements simultaneously.
- **`SCN-<year>-<n>-<slug>.md`** — the human-readable SCN record + copy of the security
  impact analysis for each change (`SCN-CSO-INF`, including item 9, the SIA).

## How this relates to the rest of the system

- **Evaluation (`SCN-CSO-EVA`):** every pull request into `main` carries a security
  impact analysis, answers to [`data/sia-questions.json`](../../data/sia-questions.json),
  and [`scripts/package/sia.py`](../../scripts/package/sia.py) derives the SCN type from it in the
  rule's order. The `scn-tag` check fails when a question the diff touches is
  unanswered or the declared `SCN-Type:` disagrees. See
  [`docs/policies/cm-policy.md`](../policies/cm-policy.md).
- **Audit records (`SCN-CSO-MAR`):** the pull requests, with their analyses and the
  `scn-tag` check runs, are the audit record of SCN evaluation activity. Every deploy
  publishes that record, signed, at `/.well-known/scn-evaluations.json` with a Markdown
  rendering ([`scripts/package/build-scn-evaluations.py`](../../scripts/package/build-scn-evaluations.py)):
  each pull request merged since the first SCN, evaluated again with the questions in
  force when it merged, its answers, declared type and derived type.
  Changes merged before the analysis existed (2026-06-03 to 2026-11-10) were reviewed on
  2026-12-18; [`pre-analysis-review-2026-12-18.md`](pre-analysis-review-2026-12-18.md)
  gives each flagged change its verdict, and the security-material ones are recorded
  retroactively as SCN-2026-051 to -065, each stating that its notice was late.
  The register and the per-change records here are the durable, structured complement to
  that history for Adaptive and Transformative changes (which produce a SIA).
  Each Adaptive or Transformative change gets its own record, closed when that change is
  verified; a later change opens a new record rather than joining an open one.
- **Historical notifications (`SCN-CSO-HIS`):** at least **12 months** of SCNs are kept
  here with the FedRAMP Certification data. Rows are never deleted; superseded records
  are retained.
- **Notifications and their mechanism (`SCN-CSO-INF`, `SCN-CSO-HRM`, `SCN-CSO-NOM`):**
  every deploy publishes each Adaptive and Transformative row of the register as a
  notification in FedRAMP's schema, signed, at
  `/.well-known/significant-change-notifications.json`, with a Markdown rendering and an
  Atom feed (`significant-change-notifications.atom`) beside it
  ([`scripts/package/build-scn.py`](../../scripts/package/build-scn.py)). The certification package
  overview lists them. There are no agency customers to address, so nothing is emailed.
- **Emergency changes (`SCN-CSO-EMG`):** handled per the IR runbook
  ([`docs/incident-response.md`](../incident-response.md)); retroactive SCN materials are
  added here within the required window.

## Index

| SCN ID | Type | Change | Status |
| --- | --- | --- | --- |
| [SCN-2026-001](SCN-2026-001-silk-reeling.md) | Adaptive | "Silk Reeling Mirror" gated app | Closed 2026-06-08, verified |
| [SCN-2026-002](SCN-2026-002-cognito-auth.md) | Adaptive | Silk Reeling auth: Basic Auth → Cognito MFA + JWT authorizer (backfilled record) | Closed 2026-07-06, verified |
| [SCN-2026-003](SCN-2026-003-cloudtrail.md) | Adaptive | CloudTrail management-events trail | Closed 2026-07-09, verified |
| [SCN-2026-004](SCN-2026-004-evidence-alerting.md) | Adaptive | Evidence SLA watchdog and operator email alerting (backfilled record) | Closed 2026-09-25, verified |
| [SCN-2026-005](SCN-2026-005-ci-identity-split.md) | Adaptive | CI identity split: read-only plan role; deploy role trusts only the prod environment | Closed 2026-09-28, verified |
| [SCN-2026-006](SCN-2026-006-remove-anthropic-interconnection.md) | Adaptive | Remove the Anthropic API interconnection; LLM feedback customer-configurable, off | Closed 2026-10-27, verified |
| [SCN-2026-008](SCN-2026-008-cr26-rule-statuses.md) | Adaptive | A status for every CR26 rule and KSI, decided in Rego; claims gate on the deploy | Closed 2026-12-02, verified |
| [SCN-2026-009](SCN-2026-009-finding-placement.md) | Adaptive | Every VDR finding lands on an inventory component | Closed 2026-12-04, verified |
| [SCN-2026-010](SCN-2026-010-trust-center-phone-and-refresh.md) | Adaptive | Trust Center on a phone and the interactive map; one-command corroboration refresh | Closed 2026-12-04, verified |
| [SCN-2026-011](SCN-2026-011-status-decisions.md) | Adaptive | Operator status decisions of 2026-12-04; an Impractical status for KSIs | Closed 2026-12-04, verified |
| [SCN-2026-012](SCN-2026-012-vdr-rules-cited.md) | Adaptive | Six vulnerability rules cited as Implemented; reviewer corrections | Closed 2026-12-04, verified |
| [SCN-2026-013](SCN-2026-013-cloudfront-access-logs.md) | Adaptive | CloudFront access logs; true decisions for CKV_AWS_86 and CKV_AWS_310 | Closed 2026-12-04, verified |
| [SCN-2026-014](SCN-2026-014-accepted-vulnerability-info.md) | Adaptive | Accepted vulnerability info enforced; VER-RPT-AVI Implemented | Closed 2026-12-04, verified |
| [SCN-2026-015](SCN-2026-015-evaluation-timeliness.md) | Adaptive | Evaluation timeliness reported; VER-TFR-EVU Implemented | Closed 2026-12-04, verified |
| [SCN-2026-016](SCN-2026-016-kev-due-dates.md) | Adaptive | CISA KEV due dates set deadlines; VDR-TFR-KEV Implemented | Closed 2026-12-04, verified |
| [SCN-2026-017](SCN-2026-017-vulnerability-detail-items.md) | Adaptive | Vulnerability detail report completed; VER-RPT-VDT Implemented | Closed 2026-12-04, verified |
| [SCN-2026-018](SCN-2026-018-class-from-profile.md) | Adaptive | FedRAMP class read from the system profile (FRC-CSO-FCP) | Closed 2026-12-04, verified |
| [SCN-2026-019](SCN-2026-019-vulnerability-groups.md) | Adaptive | Vulnerability groups share one deadline; VER-EVA-GRV Implemented | Closed 2026-12-04, verified |
| [SCN-2026-020](SCN-2026-020-evaluation-factors.md) | Adaptive | Eight evaluation factors reported per finding; VER-EVA-EFA Implemented | Closed 2026-12-04, verified |
| [SCN-2026-021](SCN-2026-021-root-mfa-hardware.md) | Adaptive | AWS root MFA moved from Duo to a hardware device; Duo now protects GitHub only | Closed 2026-12-07, verified |
| [SCN-2026-022](SCN-2026-022-page-hash-check.md) | Adaptive | Nightly check that published pages match the inventory (VDR-TFR-MVX, part 1) | Closed 2026-12-07, verified |
| [SCN-2026-023](SCN-2026-023-runtime-status.md) | Adaptive | Daily live-status checks of compute and operations resources (VDR-TFR-MVX, part 2) | Closed 2026-12-07, verified |
| [SCN-2026-024](SCN-2026-024-key-cert-dns-trail-status.md) | Adaptive | Daily live-status checks of keys, the certificate, DNSSEC and the audit trail (VDR-TFR-MVX, part 3) | Closed 2026-12-08, verified |
| [SCN-2026-025](SCN-2026-025-iam-account-status.md) | Adaptive | Daily live-status checks of IAM, the account and the security services (VDR-TFR-MVX, part 4) | Closed 2026-12-11, verified |
| [SCN-2026-026](SCN-2026-026-operator-least-privilege.md) | Adaptive | The operator's standing access becomes read-only; writes need an MFA-gated role | Closed 2026-12-10, verified |
| [SCN-2026-027](SCN-2026-027-partially-implemented-status.md) | Adaptive | Partially Implemented: one status for rules and KSIs that a real mechanism covers in part | Closed 2026-12-11, verified |
| [SCN-2026-028](SCN-2026-028-rule-decisions.md) | Adaptive | Rule decisions: governed check vectors in force, and eight rule records decided | Closed 2026-12-12, verified |
| [SCN-2026-029](SCN-2026-029-vdr-report-id.md) | Adaptive | VDR report ID: never one the redaction gate mistakes for an account ID | Closed 2026-12-12, verified |
| [SCN-2026-030](SCN-2026-030-sensitivity-screen.md) | Adaptive | Sensitive-information screen on everything published | Closed 2026-12-12, verified |
| [SCN-2026-031](SCN-2026-031-kev-preapply-gate.md) | Adaptive | Known Exploited Vulnerabilities stop the deploy before apply | Closed 2026-12-12, verified |
| [SCN-2026-032](SCN-2026-032-exploitation-assessment.md) | Adaptive | Exploitation assessment: GuardDuty threat findings feed likely exploitability | Closed 2026-12-13, verified |
| [SCN-2026-033](SCN-2026-033-assume-automatable.md) | Adaptive | Assume it's automatable: a low prediction score no longer clears a reachable finding of unknown automation | Closed 2026-12-14, verified |
| [SCN-2026-034](SCN-2026-034-public-json-cors.md) | Adaptive | Public JSON readable by web apps on other origins; every FedRAMP document checked from outside | Closed 2026-12-14, verified |
| [SCN-2026-035](SCN-2026-035-github-settings-nightly.md) | Adaptive | GitHub settings verified by the nightly, not only on deploy | Closed 2026-12-14, verified |
| [SCN-2026-036](SCN-2026-036-secure-configuration-guide.md) | Adaptive | Secure Configuration Guide published as a versioned, machine-readable artifact | Closed 2026-12-14, verified |
| [SCN-2026-037](SCN-2026-037-security-settings-comparison.md) | Adaptive | Live security settings exported and compared with the Secure Configuration Guide | Closed 2026-12-15, verified |
| [SCN-2026-038](SCN-2026-038-scg-customer-scope.md) | Adaptive | Secure Configuration Guide re-scoped to what customers get | Closed 2026-12-16, verified |
| [SCN-2026-039](SCN-2026-039-false-positives-reclassified.md) | Adaptive | Ten false-positive decisions reclassified as accepted risks | Closed 2026-12-16, verified |
| [SCN-2026-040](SCN-2026-040-classification-provenance-tags.md) | Adaptive | Every resource records who classified its data and who judged its criticality | Closed 2026-12-16, verified |
| [SCN-2026-041](SCN-2026-041-vdr-method-current-paper.md) | Adaptive | The vulnerability pipeline brought to the method paper's current version | Closed 2026-12-16, verified |
| [SCN-2026-042](SCN-2026-042-cr26-v33.md) | Adaptive | FedRAMP Consolidated Rules pinned at CR26.v33 | Closed 2026-12-16, verified |
| [SCN-2026-043](SCN-2026-043-partial-reason-risk.md) | Adaptive | Partially Implemented records state their reason and resulting risk | Closed 2026-12-17, verified |
| [SCN-2026-044](SCN-2026-044-vdr-trend-open-names.md) | Adaptive | The VDR trend names its open-finding counts for what they count | Closed 2026-12-17, verified |
| [SCN-2026-045](SCN-2026-045-trust-root-read-fails-closed.md) | Adaptive | A deploy that cannot read the trust-root state stops | Closed 2026-12-17, verified |
| [SCN-2026-046](SCN-2026-046-remove-tfsec.md) | Adaptive | Checkov is the one Terraform scanner; tfsec is removed | Closed 2026-12-17, verified |
| [SCN-2026-047](SCN-2026-047-runtime-signer-pinned.md) | Adaptive | Only the runtime signs with the runtime signing key | Closed 2026-12-18, verified |
| [SCN-2026-048](SCN-2026-048-publish-notifications.md) | Adaptive | Significant change notifications are published in FedRAMP's schema, with a feed | Closed 2026-12-18, verified |
| [SCN-2026-049](SCN-2026-049-evaluation-log.md) | Adaptive | The significant change evaluation log is published | Closed 2026-12-18, verified |
| [SCN-2026-050](SCN-2026-050-verifier-scn-check.md) | Adaptive | The external verifier's notification schema check runs | Closed 2026-12-18, verified |
| [SCN-2026-051](SCN-2026-051-deployer-oidc.md) | Adaptive | CI deploys through GitHub OIDC; the deployer's long-lived access keys are retired (recorded late) | Closed 2026-06-15, verified |
| [SCN-2026-052](SCN-2026-052-at-rest-cmk.md) | Adaptive | Customer-managed keys encrypt every Lambda environment and log group (recorded late) | Closed 2026-06-17, verified |
| [SCN-2026-053](SCN-2026-053-runtime-signal-signed.md) | Adaptive | The runtime KSI signal is signed with a KMS key (recorded late) | Closed 2026-06-17, verified |
| [SCN-2026-054](SCN-2026-054-dnssec.md) | Adaptive | DNSSEC signs the hosted zone (recorded late) | Closed 2026-06-18, verified |
| [SCN-2026-055](SCN-2026-055-audit-logging.md) | Adaptive | One-year log retention, API Gateway access logs and S3 server access logs (recorded late) | Closed 2026-06-18, verified |
| [SCN-2026-056](SCN-2026-056-lifecycle-and-dlq.md) | Adaptive | Website bucket lifecycle and a dead-letter queue for the compliance Lambda (recorded late) | Closed 2026-06-18, verified |
| [SCN-2026-057](SCN-2026-057-iam-hygiene.md) | Adaptive | Account password policy and a read-only IAM group (recorded late) | Closed 2026-06-29, verified |
| [SCN-2026-058](SCN-2026-058-s3-tls-only.md) | Adaptive | S3 bucket policies refuse requests without TLS (recorded late) | Closed 2026-06-26, verified |
| [SCN-2026-059](SCN-2026-059-sign-in-config.md) | Adaptive | Silk Reeling sign-in configuration is pinned and published (recorded late) | Closed 2026-06-27, verified |
| [SCN-2026-060](SCN-2026-060-cloudfront-headers-csp.md) | Adaptive | CloudFront managed as code, with security headers and an enforcing CSP (recorded late) | Closed 2026-06-30, verified |
| [SCN-2026-061](SCN-2026-061-evidence-signing-provenance.md) | Adaptive | The OPA policy bundle is signed, and artifacts carry provenance attestations (recorded late) | Closed 2026-06-30, verified |
| [SCN-2026-062](SCN-2026-062-remote-state.md) | Adaptive | Terraform state moves to a remote, encrypted S3 backend (recorded late) | Closed 2026-06-30, verified |
| [SCN-2026-063](SCN-2026-063-nightly-role.md) | Adaptive | The VDR refreshes nightly on its own unattended role (recorded late) | Closed 2026-08-25, verified |
| [SCN-2026-064](SCN-2026-064-headers-tightened.md) | Adaptive | Response headers tightened on the site and the app (recorded late) | Closed 2026-11-05, verified |
| [SCN-2026-065](SCN-2026-065-trust-root-observable.md) | Adaptive | CI reads the trust root's state, and the runtime checks the state bucket (recorded late) | Closed 2026-09-30, verified |
| [SCN-2026-066](SCN-2026-066-record-agreement.md) | Adaptive | Records must agree with each other, the documentation and git | Closed 2026-12-18, verified |
| [SCN-2026-067](SCN-2026-067-cbom.md) | Adaptive | A Cryptographic Bill of Materials is published | Closed 2026-12-19, verified |
| [SCN-2026-068](SCN-2026-068-scn-rules-implemented.md) | Adaptive | Seven significant change rules recorded as Implemented | Closed 2026-12-18, verified |
| [SCN-2026-069](SCN-2026-069-cbom-tls-policy.md) | Adaptive | The inventory carries the distribution's TLS policy | Closed 2026-12-19, verified |
| [SCN-2026-070](SCN-2026-070-layer-restructure.md) | Adaptive | Layer restructure: system → package → trust | Closed 2026-12-22, verified |
| [SCN-2026-071](SCN-2026-071-tests-by-layer.md) | Adaptive | Tests and fixtures move into layer folders | Closed 2026-12-19, verified |
| [SCN-2026-072](SCN-2026-072-impact-level-and-class.md) | Adaptive | The impact level and the FedRAMP class are stated as two facts | Closed 2026-12-19, verified |
| [SCN-2026-073](SCN-2026-073-deploy-on-dispatch.md) | Adaptive | A deploy is started by hand; a merge runs the checks | Closed 2026-12-19, verified |
| [SCN-2026-074](SCN-2026-074-decision-register-system-layer.md) | Adaptive | The decision register moves to the system layer; the Trust Center reads package output | Closed 2026-12-19, verified |
| [SCN-2026-075](SCN-2026-075-ksi-signal-split.md) | Adaptive | The KSI signal's builder splits into inventory collection and signal derivation | Closed 2026-12-19, verified |
| [SCN-2026-076](SCN-2026-076-align-on-20x.md) | Adaptive | The package aligns on FedRAMP 20x: the Rev5 control mapping is removed | Closed 2026-12-21, verified |
| [SCN-2026-077](SCN-2026-077-reconcile-split.md) | Adaptive | The reconciliation gate splits into system, package and trust gates | Closed 2026-12-21, verified |
| [SCN-2026-078](SCN-2026-078-deploy-split.md) | Adaptive | The deploy splits into system, package and trust workflows, each signing what it builds | Closed 2026-12-22, verified |
| [SCN-2026-079](SCN-2026-079-records-name-what-they-wait-on.md) | Adaptive | A rule record that says something is missing fails the build once it exists | Open |
| [SCN-2026-081](SCN-2026-081-iam-access-key-age.md) | Adaptive | A daily live check of IAM access key age | Open |
| [SCN-2026-082](SCN-2026-082-runtime-says-what-it-checked.md) | Adaptive | The runtime signal says how many KSIs it really checked live | Open |
| [SCN-2026-083](SCN-2026-083-notice-deadlines.md) | Adaptive | Each adaptive change's notice shows when it was due and given, and an overdue one fails a daily check | Open |
| [SCN-2026-084](SCN-2026-084-incident-log.md) | Adaptive | Events are evaluated for FedRAMP reportability in a published incident log | Open |
| [SCN-2026-085](SCN-2026-085-monthly-vulnerability-activity-report.md) | Adaptive | A monthly vulnerability detection and response activity report | Open |
| [SCN-2026-086](SCN-2026-086-minimum-assessment-scope.md) | Adaptive | Publish the Minimum Assessment Scope | Open |
| [SCN-2026-087](SCN-2026-087-unjudged-earns-no-credit.md) | Adaptive | A rule that could not judge a resource earns no KSI credit | Open |
| [SCN-2026-088](SCN-2026-088-plan-only-rules.md) | Adaptive | A rule that reads only the plan is not counted as a live check | Open |
| [SCN-2026-089](SCN-2026-089-app-serves-pose-runtime.md) | Adaptive | The app serves its pose runtime itself; private vulnerability reporting | Open |
| [SCN-2026-090](SCN-2026-090-unread-cloudfront-settings.md) | Adaptive | A failed CloudFront read is reported as unassessed, and stale statements are corrected | Open |
| [SCN-2026-091](SCN-2026-091-reasons-from-checks.md) | Adaptive | The Security Decision Record writes its reasons from checks | Open |
| [SCN-2026-092](SCN-2026-092-deploy-role-keys-and-audit-log.md) | Adaptive | The deploy role loses control of the audit log and the encryption keys | Open |
