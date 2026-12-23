# Compliance pipeline: codebase map

Confirm against the working tree on first use, and correct this file in the same PR when reality differs.

## The canonical inventory and its artifacts

- `scripts/system/collect-inventory.py` collects **the canonical inventory** (system layer) into `build/system/inventory-components.json`; `scripts/package/build-ksi-signal.py` joins it with the validations, KSI statuses and provenance into the KSI signal (package layer). `build_html_components()` hashes every `*.html` under `website/` into it as an `html_artifact`.
- `scripts/system/collect-findings.py` collects the scanner findings (OPA, Checkov, Dependabot, Grype, normalized findings, ZAP; system layer) into `build/system/findings.json` and checks the ZAP report's age. The VDR builder (`scripts/package/build-vdr-report.py`, package layer) evaluates them, and it and the CR26 record builders derive from the inventory:
  - `build-sdr.py`: the Security Decision Record (the 20x record: per rule and per KSI; no Rev5 per-control view).
  - `build-ksi-metrics.py` (`_ksi_metrics.py`): the daily KSI metric history (SDR-CSX-KMT). Both workflows run it; the deploy just before `build-sdr.py`, which carries the history and fails unless today's statuses are its own. `fetch-verified.sh` fetches a published artifact and keeps it only when its signature verifies. The identities to verify against are pinned once, in `data/package/signers.json`, read through `scripts/lib/_signers.py`.
  - `build-cpo.py`: the Certification Package Overview.
  - `build-mas.py`: the Minimum Assessment Scope, from the inventory, the boundary classification, `data/minimum-assessment-scope.json` and `data/third-party-components.json`. A new component needs a set, a flow or a reason, and a data store a metadata entry; `tests/package/test_mas.py` checks that against the Terraform before a deploy does.
  - `build-cr26-vdr.py`: turns the VDR report into FedRAMP's VDT, AVI and history reports.
  - `build-vdr-monthly.py`: the monthly activity report (VER-TFR-MHR). Each deploy and nightly adds its run to the published month; work outside the pipeline comes from `data/package/vdr-activities.json`.
- The CR26 reports are validated against FedRAMP's 2026-06-24 JSON schemas by `scripts/package/_fedramp_schema.py` before they are written; a report that does not validate is never written. The schemas are vendored verbatim, with their sha256s, in `infrastructure/schemas/fedramp-2026-06-24/`.
- `scripts/system/_decisions.py` reads the decision register `data/system/decisions.json`. Under CR26 the register replaced the POA&M. The VDR builder, the vulnerability gate, reconciliation and the trust center all read it.
- `scripts/lib/_common.py` holds the shared helpers: `sha256_file`, `sid`.

## Gates

- The reconciliation gate runs in CI before publish and fails closed, as three gates in order, one per layer (`scripts/lib/_reconcile.py` holds what they share): `reconcile-system.py` ((a) live AWS against the collected inventory, (i) live tags), `reconcile-package.py` ((a) the signal carries the collected inventory, (b), (c), (d) for the FedRAMP files, (e), (h), (j)) and `reconcile-trust.py` ((d) for the Trust Center page, (f), (l), and the published `reconcile-report.json`). Each passes a hand-off to the next. The letters run (a)–(l); (g) and (k) are retired. The ones referred to most:
  - (e) binding: the VDR, SDR and CPO are built from one inventory `signal_id`.
  - (f) publish freshness: the staged artifacts carry the current commit and an `emitted_at`. It has **no staleness threshold**; see pitfalls.
  - (h) finding coverage: every VDR finding carries a `decision_id` that resolves to an in-force record in `data/system/decisions.json`.
  - (l) boundary map: fails on an unclassified component.
- OPA policies live in `infrastructure/policy/` (`accessibility.rego` among them), plus `policies/triage.rego`, which decides the VDR triage.
- `scripts/system/vuln-gate.py` is the vulnerability gate; `scripts/system/detection-gate.py` fails the run when a scanner or feed failed.
- AWS-native vs cloud-agnostic: `scripts/system/fetch-detection-feeds.sh` fetches only platform-neutral feeds; `scripts/system/fetch-aws-feeds.sh` fetches the AWS ones and `scripts/system/aws-findings-adapter.py` turns them into normalized findings (`infrastructure/schemas/findings.schema.json`), the only form `collect-findings.py --findings` reads. A new AWS feed goes in the adapter, never in the builder; each feed's `platform` is in `infrastructure/schemas/detection-feeds.json`.
- `scripts/trust/check-published-redaction.py` scans what the deploy publishes for identifiers that must not leave.

## Published artifacts (`/.well-known/`)

- `website/.well-known/` is the publish root. In git it tracks only `security.txt` and `vdr-trend.json`. Everything else there is gitignored build output that the deploy signs and uploads, and the website sync excludes `.well-known/*`.
- Every freshness window is a governed value in one of three registers, one per layer (`infrastructure/schemas/freshness-system.json`, `freshness-package.json`, `freshness-trust.json`): one entry per published artifact, schema-validated, with who decided it and a review date. The trust center, the watchdog (Lambda and alarm thresholds) and `scripts/trust/check-evidence-freshness.py` all read them and fail closed without them. The trust layer reads the first two from the package manifest, which carries them whole; `scripts/package/build-package-manifest.py --registers-only` writes just the registers.
- Published reporting must be under 24 hours old.

## Boundary map

- `scripts/package/build-boundary-graph.py` generates the map **on every deploy** from the inventory and the resource references that `scripts/system/collect-references.py` reduces Terraform state to (`build/system/resource-references.json`). Only that collector reads state, which can hold secrets. The map is published signed at `/.well-known/boundary-map.json`.
- `docs/boundary/boundary-classification.json` is the operator-owned meaning: zones, groups, declared nodes and the data-flow table.
- `tools/boundary-map/corroborate.py` (local only) corroborates the map independently with RAMPART on TAP, which collects the account from the AWS APIs. The operator runs it and commits `docs/boundary/corroboration.json`. The deploy signs and publishes it as `/.well-known/boundary-corroboration.json`, and the trust center reports its result and age (30-day window). Resources only TAP sees go to the decision queue.

## Trust Center

- `scripts/trust/build-trust-center.py` builds `/.well-known/trust-center.json` (signed): the "is this picture true?" checks, the queue of decisions that need a person, the policy catalog, the escalation rate and the decision log. All of it is derived from this build's artifacts and from the registers, which it reads only through `scripts/package/build-trust-center-inputs.py` (package layer: `build/package/decision-log.json` and `trust-center-inputs.json`). It runs after the reconciliation gate, and fails closed if its inputs are bound to another inventory.
- `website/trust/index.html` and `website/assets/js/trust.js` render it. The page re-checks the runtime signal and the nightly beacon live against the published freshness windows. `/viewer.html` is a redirect stub.

## Workflows and runtime

- `.github/workflows/deploy.yml`: the gated deploy, started by a person on `main`. **No `schedule:` or `push:` trigger**: every path to `terraform apply` is human-initiated and human-approved. It calls, in order:
  - `deploy-with-opa.yml`: the checks (tests, plan, policy gate, accessibility scan, app build), which also run on every pull request and push. The plan role's trust pins this file's name.
  - `system-deploy.yml`: the only job that names `prod` (human reviewer) and holds the deploy role. It applies, collects the inventory, findings and live checks, hands the package build a fixed list of masked and screened files (`scripts/system/pack-handoff.py`), then runs `update-cache-version.js` output through the S3 sync.
  - `package-build.yml`: no AWS credentials. Builds, gates and signs every FedRAMP file and the manifest, and hands on exactly that (`scripts/package/pack-package.py`).
  - `trust-publish.yml`: verifies the package against its manifest, builds and signs the Trust Center, and publishes with the publish role.
- Each layer signs with its own workflow identity (`data/package/signers.json`). Workflow artifacts of a public repository are downloadable by anyone signed in to GitHub: hand on only what the two pack scripts list.
- `.github/workflows/evidence-nightly.yml`: the unattended VDR refresh, twice a day plus once after every successful deploy (`workflow_run`). `collect` re-scans with Syft and Grype against a fresh vulnerability DB, compares live AWS with the published inventory, and checks the served pages and settings. The `refresh` job of `package-build.yml` rebuilds, gates and signs the vulnerability reports and adds the day's point to the KSI metric history `.well-known/ksi-metrics.json` (`build-ksi-metrics.py`, SDR-CSX-KMT) from the run's own gate results, before the upload. The `refresh` job of `trust-publish.yml` verifies them against the signed manifest and uploads them with the nightly's role. `status` then writes the beacon `.well-known/vdr-status.json`, pass or fail. Its alerting is its own `alert` job (a GitHub issue).
- `.github/workflows/scn-deadlines.yml`: every day, compares the SCN register with the published, signature-verified notifications and fails when notice of a finished adaptive change is overdue (SCN-ADP-NTF, `scripts/package/check-scn-deadlines.py`). No AWS access; the failed run is the alert. `build-scn.py` publishes each notice's due date, given date and result, carrying the given date from the published file.
- `infrastructure/evidence-sla-watchdog.tf` and `infrastructure/evidence-sla-watchdog/`: the evidence SLA watchdog. An hourly Lambda reads every artifact in the freshness config from the bucket (AWS APIs only, no internet egress) and publishes ages and counts as CloudWatch metrics. Four alarms email the operator through a CMK-encrypted SNS topic. The email subscription is created out of band so no address enters Terraform state. Runbook: `docs/runbooks/evidence-sla-alarm.md`.
- `infrastructure/lambda/`: the runtime Lambda. `infrastructure/bootstrap/`: the IAM trust layer, CloudFront (including the site CSP and headers), DNSSEC and the remote-state backend. The operator applies it by hand.

## AWS

The account is referenced in the published KSI signal; never commit it. `us-east-2` holds the site, app, Lambda, S3, CloudWatch, API Gateway and Secrets Manager. `us-east-1` holds ACM, CloudFront and the DNSSEC and CloudFront KMS keys. Confirm before acting.

## Make targets

| Target | What it does |
|---|---|
| `make dev-setup` | Creates `.venv` from `requirements-dev.txt`, which pins exactly what CI installs |
| `make check` | `lint` (ruff), `typecheck` (mypy, `scripts/`), `test` (pytest), `test-policies` (opa fmt, coverage floor, policy tests). Hermetic: no AWS, network, state or generated artifacts. About 4s; the first non-zero exit wins |
| `make check-full` | `check` plus `reconcile`. Needs generated artifacts, so it needs AWS |
| `make -C infrastructure plan` | `terraform plan` with the OPA compliance check |
| `make -C infrastructure apply-infra` | Applies the reviewed plan, **against production**. Publishes nothing |
| `make -C infrastructure pipeline` | `dev-setup validate plan apply-infra`, which **applies to production**. Never use it to check anything |
| `make -C infrastructure deploy` | A stub that refuses, by design |
| `make -C infrastructure verify-published` | Fetches and verifies the live published evidence |
