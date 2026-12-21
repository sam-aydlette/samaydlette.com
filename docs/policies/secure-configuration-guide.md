# Secure Configuration Guide (FedRAMP 20x SCG)

The Secure Configuration Guide is published on every deploy, in two forms, with no access request:

- <https://samaydlette.com/.well-known/secure-configuration-guide.json>: machine-readable (`SCG-ENH-MRG`), signed.
- <https://samaydlette.com/.well-known/secure-configuration-guide.md>: the same content for a person to read.

The Certification Package Overview links it as its `secureConfigurationGuidance` (`SCG-CSO-AUP`).

## Where it comes from

- [`data/secure-configuration.json`](../../data/secure-configuration.json) is the register. Its `customer` section is the guide proper (`SCG-CSO-RSC`). FedRAMP places top-level administrative accounts within the offering, for a customer organization (FRD-TLA), and this offering gives customers none, and no privileged accounts: every Silk Reeling user has the same single role, and only the provider creates, changes or removes accounts. The section says so, describes the Silk Reeling user account (access, configuration, operation, decommissioning) and lists the settings that protect it.
- The register's `accounts` and `settings` are the provider's own accounts (the AWS root user, the GitHub repository owner, the operator, the CI roles) and their hardening baseline, with each setting's recommended value, security implication, what sets it and the live checks that read it. The guide publishes them after the customer section, labelled as not customer settings.
- The cryptographic modules, with their CMVP status, come from [`data/cds/offering.json`](../../data/cds/offering.json), the same list the CPO publishes (`CMU-CSO-CMD`).
- [`scripts/package/build-scg.py`](../../scripts/package/build-scg.py) builds the guide. It fails on an incomplete entry. The release history is the register's git log.

GitHub is outside the authorization boundary: the inventory lists it as external components (`ext::github-repo`, `ext::github-oidc`). Its owner account is in the provider baseline because it controls what the pipeline deploys into the boundary, and because the deploy roles trust its OIDC identity.

## What is not checked live

A setting that no check reads is published as "not checked live". Some of the GitHub owner's settings (the default workflow token permissions; required reviews, force-push and deletion on `main`) need repository admin access to read, which the workflows do not have. The nightly reads the prod reviewer, the nightly's branch policy and main's required checks (`github.settings`).

Each setting's `expected` is its machine-comparable form; a customer setting uses its baseline setting's form or says why it is not observed (`SCG-ENH-MRG`). The daily runtime emitter exports the live value of every AWS setting the guide names to <https://samaydlette.com/.well-known/security-settings.json>, signed with the runtime signal's key (`SCG-ENH-EXP`). [`scripts/package/compare-scg.py`](../../scripts/package/compare-scg.py) compares that export and the GitHub settings with the guide, and the evidence nightly runs it twice a day as `scg.compare`, as provider hardening evidence. The rules about customers' top-level and privileged accounts (`SCG-CSO-SDF`, `SCG-ENH-CMP`, `SCG-ENH-VRH`) are Not Applicable, since there are none. `SCG-ENH-API` is not built: no API lets a user view or change their own settings. Each rule's status is in the SDR.

> **Effective dates.** The Secure Configuration Guide rules (`SCG-*`) and the Addressing-FedRAMP-Communication rules (`AFC-*`) carry the earliest CR26 deadlines: their grace period ended **2026-07-01**. Each SCG rule's status is in the SDR. AFC is N/A for this unsponsored system (see [`docs/cr26-applicability.md`](../cr26-applicability.md)).
