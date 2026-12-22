# Verify the published evidence yourself

Everything this system claims is published under
[`/.well-known/`](https://samaydlette.com/.well-known/) and **signed by the exact
GitHub Actions workflow that produced it.** You do not have to trust this repo's
word for any of it — you can reproduce the verification from the public internet,
with no credentials and no AWS access.

That reproducibility is the whole point. Continuous authorization only becomes
*reciprocity* when a second party can take the provider's evidence and reach the
same verdict independently. This is that handshake.

## One command

From a clone of this public repo:

```
scripts/trust/verify-published.sh                 # verify the live site
make verify-published                       # same, via make
scripts/trust/verify-published.sh https://host/.well-known   # any other base
```

It fetches the live artifacts and runs three layers of checks, then prints
`PASS` / `FAIL`.

## What each layer proves — and how independent it is

**1. Signatures + provenance — fully independent.** `cosign` confirms each
artifact was produced by this repo's *pinned* workflow identity, recorded in the
public Sigstore/Rekor transparency log. The trust roots are Sigstore and a
public identity string — not this repo, and not the verifier script. You can run
these two commands with nothing but `cosign` installed:

```
IDENTITY='https://github.com/sam-aydlette/samaydlette.com/.github/workflows/package-build.yml@refs/heads/main'
ISSUER='https://token.actions.githubusercontent.com'

# the canonical inventory (Sigstore bundle)
cosign verify-blob --bundle ksi-signal.bundle \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" ksi-signal.json

# a derived artifact (inline-DSSE in-toto attestation)
cosign verify-blob-attestation --new-bundle-format --type slsaprovenance1 \
  --bundle security-decision-record.json.intoto.jsonl \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" security-decision-record.json
```

**Bundle format.** Every `.bundle` is a standard Sigstore bundle
(`application/vnd.dev.sigstore.bundle.v0.3+json`), not cosign's older
`base64Signature`/`cert`/`rekorBundle` layout, so any Sigstore verifier can
check it, not only cosign. cosign 2.4 or newer reads it with the command above;
older releases cannot. With sigstore-python instead:

```
python -m pip install sigstore
sigstore verify identity --bundle ksi-signal.bundle \
  --cert-identity "$IDENTITY" --cert-oidc-issuer "$ISSUER" ksi-signal.json
```

**One signer per layer.** A deploy runs three workflows, and each signs what it
builds: `system-deploy.yml` the policy bundle, `package-build.yml` the FedRAMP
package (the two files above), and `trust-publish.yml` the Trust Center's own
files. `data/package/signers.json` lists the identities, and `llms.txt` names the
signer of each published file. A verifier of the package alone pins only the
package signer.

**The nightly refresh uses the same package signer.** The vulnerability reports,
their attestation, the KSI metrics and the manifest are refreshed twice a day so
they stay inside their 24-hour window. The refresh has no reviewer. It calls the
same `package-build.yml` as a deploy, so one pin covers both. The certificate also
records the workflow that called it: `deploy.yml` for a reviewed deploy,
`evidence-nightly.yml` for the refresh.

The nightly's own identity signs its status file, `vdr-status.json`:

```
NIGHTLY='https://github.com/sam-aydlette/samaydlette.com/.github/workflows/evidence-nightly.yml@refs/heads/main'
```

Until SCN-2026-078's cleanup, `scripts/trust/verify-published.sh` also accepts that
identity on the refreshed files, because the nightly signed them before the
change. All are pinned workflows in this public repository running on `main`. If
you prefer one expression, `--certificate-identity-regexp` over
`https://github.com/sam-aydlette/samaydlette.com/.github/workflows/.+` covers
all of them; that is the form the README uses.

**2. Provenance claims — dependency-free.** `scripts/package/verify-attestation.py` reads
the in-toto predicate (no cosign, no third-party libraries) and checks it binds
each artifact's sha256 to the canonical inventory (`signal_id` + hash), the
generator, and a commit.

**3. Cross-artifact consistency — AWS-free.** The package and trust reconciliation
gates (`scripts/package/reconcile-package.py`, `scripts/trust/reconcile-trust.py`) check the
published set is internally coherent: every artifact carries the same inventory
`signal_id` and commit, and every VDR finding resolves to an in-force record in
the decision register at that commit (invariants **b–f, h, j, l**). The system
gate's live invariants need AWS and are deferred here.

## Honest scope

The two **live-state** reconciliation invariants — **(a)** live-resource
completeness and **(i)** live-tag ↔ inventory equality — require AWS credentials
and **cannot** be reproduced by an external party. Those are the provider's to
run in CI, and they are, on every deploy. This verifier says so rather than
implying an outsider can check them. Everything else here, a stranger can.

## Two signature formats (Task 15 note)

The canonical inventory is signed with the legacy `cosign sign-blob` **Sigstore
bundle** (`ksi-signal.bundle`); the derived OSCAL/VDR artifacts use the newer
`cosign attest-blob --new-bundle-format` **inline-DSSE in-toto attestation**
(`*.intoto.jsonl`). Both are Sigstore-signed against the same pinned identity, so
both verify with `cosign`; the difference is that the DSSE form also carries a
machine-readable SLSA provenance predicate that a non-cosign consumer can act on
(layer 2 above). Converging the inventory onto the DSSE form is a tracked
follow-up; keeping the `.bundle` in the meantime costs nothing and stays
verifiable, so it is not urgent.
