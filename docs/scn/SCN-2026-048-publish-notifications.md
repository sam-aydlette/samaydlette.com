# SCN-2026-048 — Significant Change Notification & Security Impact Analysis
## Significant change notifications are published in FedRAMP's schema, with a feed

| | |
| --- | --- |
| **SCN ID** | SCN-2026-048 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-17 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change adds signed artifacts to the published certification package and
repairs records in the SCN register. That changes what the package contains, so
it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** every deploy publishes each Adaptive and Transformative
  change in the register as a notification in FedRAMP's schema
  (`significant-change-notifications.json`), signed, with a Markdown rendering and
  an Atom feed (`significant-change-notifications.atom`). The certification package
  overview lists them. Register records SCN-2026-001 to -008 use the current
  status wording; SCN-2026-005 gains its finish date, and the SCN-2026-018 row,
  which a stray comma had shifted, is repaired from its record. The trust center
  counts "Closed <date>, verified" as verified.
- **Reason:** the register was the only record, so no notification existed in
  FedRAMP's schema and the package documented no notification mechanism of its
  own. The trust center listed 38 closed, verified changes as unverified.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Published content:** the notifications carry only what the public register
  already holds. The redaction gate scans the JSON, Markdown and feed before
  upload.
- **Signing:** the JSON and the feed are signed by the deploy workflow's keyless
  identity, like the rest of the package.
- **Fail-closed:** a register row with a missing required field, a bad date, an
  unknown type or the wrong number of fields stops the build.

### Verification plan (post-implementation)

1. The deploy publishes `significant-change-notifications.json`, `.md` and `.atom`
   with their signatures.
2. Every notification validates against FedRAMP's schema, and the signatures
   verify against the deploy identity.
3. The published certification package overview lists the notifications and the feed.
4. The trust center no longer lists closed, verified changes as unverified.
5. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of 99294f3 (run 50312261321). The deploys of 895315f and d75bcb3 published the
notifications but stopped at the external verifier's schema check, which did not
compile (repaired under SCN-2026-050); this is the first deploy that ran it.

1. `significant-change-notifications.json`, `.md` and `.atom` are served with their
   signature bundle.
2. `make -C infrastructure verify-published`, run from that commit, passes: every
   notification validates against FedRAMP's SCN schema, and the signature verifies
   against the pinned deploy workflow identity.
3. The published certification package overview lists the notifications and the
   feed.
