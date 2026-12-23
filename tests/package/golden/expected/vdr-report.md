# Vulnerability Detection and Response Report

- **Class:** C (impact level Moderate)
- **Emitted:** 2026-11-05T12:00:00+00:00
- **Bound to inventory signal:** `12345678-1234-4123-8123-123456789abc`
- **Source of truth:** the signed `vdr-report.json`; this is its human-readable rendering per VER-TFR-MHR.

## Summary

- Findings: **14** | Open: **10** | Dispositioned: **4** (risk-accepted 4)
- Blocking: **0** | KEV: **0** | Accepted risks: **12** (4 findings below, 8 suppressed checks)
- Open findings by PAIN: N1=8, N2=1, N3=0, N4=1, N5=0
- Unique CVEs: 3 (3 open)

## Findings (14: 10 open)

| Tracking ID | Source | PAIN | IRV | LEV | First detected | Due | Overdue | Disposition |
|---|---|---|---|---|---|---|---|---|
| opa-aws_cloudwatch_log_group-golden-log-retention | opa | N1 | Y | Y | 2026-11-05 | — | no | open |
| checkov-CKV_AWS_18-aws_s3_bucket.golden | checkov | N1 | Y | Y | 2026-11-05 | — | no | risk-accepted |
| checkov-CKV_AWS_117-aws_lambda_function.golden | checkov | N1 | Y | Y | 2026-11-05 | — | no | risk-accepted |
| dependabot-GHSA-gold-0000-0003 | dependabot | N1 | Y | Y | 2026-10-30 | — | no | open |
| grype-CVE-2099-1101-pkg:npm/golden-lib@2.0.0 | grype | N1 | Y | Y | 2026-11-05 | — | no | open |
| grype-GHSA-gold-0000-0002-pkg:pypi/golden-py@1.4.0 | grype | N1 | Y | Y | 2026-11-05 | — | no | open |
| inspector-CVE-2026-0001-samaydlette-com-silk-reeling-examplepkg | inspector | N4 | Y | Y | 2026-11-01 | 2026-11-09 | no | open |
| access-analyzer-11111111-2222-3333-4444-555555555555 | access-analyzer | N1 | N | N | 2026-11-01 | — | no | open |
| security-hub-Lambda.3-samaydlette-com-silk-reeling | security-hub | N1 | Y | Y | 2026-11-21 | — | no | risk-accepted |
| security-hub-IAM.19-read_only | security-hub | N2 | Y | Y | 2026-11-21 | 2026-12-23 | no | risk-accepted |
| guardduty-Policy-IAMUser-RootCredentialUsage-2026-11-03 | guardduty | N1 | Y | Y | 2026-11-03 | — | no | open |
| zap-10038 | zap | N2 | Y | Y | 2026-11-02 | 2026-12-23 | no | open |
| zap-10021 | zap | N1 | Y | Y | 2026-11-02 | — | no | open |
| zap-90004 | zap | N1 | Y | Y | 2026-11-02 | — | no | open |

## Accepted risks with suppressed checks (8)

| Tracking ID | PAIN | Decision | Explanation |
|---|---|---|---|
| CKV_AWS_144 | N1 | DEC-003 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |
| CKV_AWS_23 | N1 | DEC-004 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |
| CKV_AWS_68 | N2 | DEC-007 | Cost trade-off (~$120/year) for a demonstration system with no real users. The site is static, but the Silk Reeling app adds a sign-in and an API. Partial prote |
| CKV_AWS_174 | N1 | DEC-008 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |
| CKV_AWS_117 | N1 | DEC-010 | The functions run outside a VPC, so they can reach the internet, and nothing restricts or watches that traffic. The Silk Reeling function handles customer data  |
| CKV_AWS_115 | N2 | DEC-012 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |
| CKV_AWS_50 | N1 | DEC-014 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |
| CKV_AWS_272 | N2 | DEC-015 | Suppressed in .checkov.yaml; see the corresponding decision record for rationale. |

---
_Rules: VER-EVA-* (evaluation); VDR-TFR-PVR (Class C remediation timeframes); VER-RPT-VDT / VER-RPT-AVI (reporting); VDR-TFR-KEV / CISA BOD 26-04 (KEV)._

