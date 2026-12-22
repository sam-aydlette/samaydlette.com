# SCN-2026-078 — Significant Change Notification & Security Impact Analysis
## The deploy splits into system, package and trust workflows, each signing what it builds

| | |
| --- | --- |
| **SCN ID** | SCN-2026-078 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-22, verified.** |
| **Date initiated** | 2026-12-22 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

This is Phase 11 of the layer restructure (SCN-2026-070). It gets its own SCN
because it changes published output: a new signed package manifest, new signer
identities on every signed file, and a new AWS role that publishes them.

It is Adaptive. It is not Transformative:
- no new external party;
- no federal data;
- no customer-responsibility or class change;
- no role gains a permission; the new role holds a subset of what the deploy
  role already had.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - **The package manifest.** `package-manifest.json`, signed, lists every
    package file by sha256 and carries the system and package freshness
    registers. The freshness register is one file per layer, with every window
    unchanged.
  - **The workflows.** `deploy.yml`, started by a person on `main`, runs the
    checks and then three workflows in order:
    - `system-deploy.yml` applies the infrastructure, collects the inventory
      and findings, and uploads the site. It is the only job that names the
      `prod` environment, so one approval covers one deploy.
    - `package-build.yml` builds, gates and signs the FedRAMP package. It has
      no AWS credentials.
    - `trust-publish.yml` verifies the package against its manifest, builds
      the Trust Center, and publishes both.
  - **Signers.** Each workflow signs what it builds. Before, one deploy
    identity signed everything. `data/package/signers.json` lists the
    identities, and `llms.txt` names the signer of each published file.
  - **The publish role.** `trust-publish.yml` uses a role that can write only
    the published evidence keys and cannot delete.
  - **Issued reports.** The first deploy verifies each issued Ongoing
    Certification Report under the retired deploy identity and signs it again
    under the package signer. The report files do not change.
  - **The evidence refresh.** The nightly is split the same way. It collects
    and checks the system, then calls `package-build.yml` and
    `trust-publish.yml`. The package signer now signs the refreshed reports;
    the nightly's identity signs only its status file. Its role and its
    permissions do not change.
- **Reason:** the system, the package and the trust surface can each change or
  be replaced without breaking the others (design principle 1).
- **Customer impact:** none; there are no agency customers. Anyone who pinned
  the old deploy identity must pin the new ones.

## 3. Security impact analysis

- **Less privilege where the evidence is built and published:** the package
  build cannot reach AWS, and the publish step cannot change infrastructure,
  the site or the nightly's status files.
- **What passes between workflows is public:** anyone signed in to GitHub can
  download a public repository's workflow artifacts. Each hand-off is a fixed
  list of files. A resource property marked sensitive is masked, and any file
  holding an account number outside an ARN, a policy document or a credential
  pattern stops the deploy.
- **Corrected 2026-12-22, after the first deploy:** this section said the
  Terraform state never leaves the system job. That was wrong. Since June 2025
  the checks job had uploaded its Terraform plan as a workflow artifact, kept
  for five days, and a saved plan embeds the whole state: the AWS account ID,
  the configuration and an email address. A scan found no credential in it.
  The checks job now hands on only the policy results and the trust-root
  summary, masked and screened, and a test stops any workflow from uploading
  a plan or a state file. The existing copies are deleted after this fix
  merges.
- **When the package can be read:**
  The package reaches GitHub shortly before the Trust Center's own gates run,
  so its files can be read there before they are published.
- **Integrity between workflows:** the publish step verifies the manifest's
  signature under the package identity, then every file's sha256, before it
  holds AWS credentials.
  It takes the package as data: a file that would replace anything in its own
  checkout stops the run.
- **An unattended run can now get the package signature:** the refresh calls
  the package build without a reviewer. It can rebuild only the vulnerability
  reports, the KSI metrics and the manifest, on the inventory a reviewed deploy
  published, and its role can upload only those files. The certificate names
  the calling workflow, so a verifier can tell the two apart.
- **The daily persistent-validation result** in the KSI metrics now covers
  every check before the upload and not the upload itself, which the status
  file reports. No KSI's status depends on the upload. If a check in the
  publish step fails, nothing from that run is published, metrics included;
  before, the metrics still were.
- **Order of publication:** the site's pages go live at the end of the system
  job, before the package is built. If a later job fails, the new pages are
  live with the previous evidence until the deploy is run again.
- **Earlier signatures:** the retired deploy identity stayed accepted only
  until every published file carried a new signature. Both happened on
  2026-12-22; it is now removed, with the one-time re-signing and the trust
  entry that let the old workflow file assume the deploy role. The nightly's
  identity is no longer accepted on the package's files.
- **Between the merge and the deploy:** the evidence refresh can fail, because
  the published set does not yet have the manifest it refreshes. The failure
  is reported as an alert and publishes nothing.

### Verification plan (post-implementation)

1. One approval starts the system job, and the package and publish jobs run
   without another.
2. `make -C infrastructure verify-published` passes under the new identities.
3. The issued report verifies under the package signer.
4. The evidence refresh after the deploy passes and publishes.
5. After the refresh is split, one refresh passes, `verify-published` passes,
   and the refreshed reports verify under the package signer.
6. The published inventory lists the publish role, and live reconciliation
   passes.
