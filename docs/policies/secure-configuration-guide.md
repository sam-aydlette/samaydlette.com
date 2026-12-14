# Secure Configuration Guide (FedRAMP 20x SCG)

The Secure Configuration Guide is published on every deploy, in two forms, with no access request:

- <https://samaydlette.com/.well-known/secure-configuration-guide.json>: machine-readable (`SCG-ENH-MRG`), signed.
- <https://samaydlette.com/.well-known/secure-configuration-guide.md>: the same content for a person to read.

The Certification Package Overview links it as its `secureConfigurationGuidance` (`SCG-CSO-AUP`).

## Where it comes from

- [`data/secure-configuration.json`](../../data/secure-configuration.json) is the register. It holds the top-level administrative accounts (the AWS root user and the GitHub repository owner) and the privileged accounts, with how each is named, accessed, configured, operated and decommissioned. It also holds each security setting, with the account that can change it, its recommended value, its security implication, what sets it, and the live checks that read it (`SCG-CSO-RSC`).
- The cryptographic modules, with their CMVP status, come from [`data/cds/offering.json`](../../data/cds/offering.json), the same list the CPO publishes (`CMU-CSO-CMD`).
- [`scripts/build-scg.py`](../../scripts/build-scg.py) builds the guide. It fails on an incomplete entry. The release history is the register's git log (`SCG-ENH-VRH`).

GitHub is outside the authorization boundary: the inventory lists it as external components (`ext::github-repo`, `ext::github-oidc`). Its owner account is covered because it controls what the pipeline deploys into the boundary, and because the deploy roles trust its OIDC identity.

## What is not checked live

A setting that no check reads is published as "not checked live". Some of the GitHub owner's settings (the default workflow token permissions; required reviews, force-push and deletion on `main`) need repository admin access to read, which the workflows do not have. The nightly reads the prod reviewer, the nightly's branch policy and main's required checks (`github.settings`).

Each setting's `expected` is its machine-comparable form. The daily runtime emitter exports the live value of every AWS setting the guide names to <https://samaydlette.com/.well-known/security-settings.json>, signed with the runtime signal's key (`SCG-ENH-EXP`). [`scripts/compare-scg.py`](../../scripts/compare-scg.py) compares that export and the GitHub settings with the guide, and the evidence nightly runs it twice a day as `scg.compare` (`SCG-ENH-CMP`). The API and secure-default rules (`SCG-ENH-API`, `SCG-CSO-SDF`) are not built yet. Each rule's status is in the SDR.

> **Effective dates.** The Secure Configuration Guide rules (`SCG-*`) and the Addressing-FedRAMP-Communication rules (`AFC-*`) carry the earliest CR26 deadlines: their grace period ended **2026-07-01**. Each SCG rule's status is in the SDR. AFC is N/A for this unsponsored system (see [`docs/cr26-applicability.md`](../cr26-applicability.md)).
