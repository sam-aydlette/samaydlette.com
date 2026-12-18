# SCN-2026-049 — Significant Change Notification & Security Impact Analysis
## The significant change evaluation log is published

| | |
| --- | --- |
| **SCN ID** | SCN-2026-049 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-18 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change adds a signed artifact to the published certification package and a
build step to the deploy. That changes what the package contains and how it is
produced, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** every deploy publishes `scn-evaluations.json`, signed,
  with a Markdown rendering. It holds one entry for each pull request merged into
  `main` since the first SCN. A change merged after the security impact analysis
  existed is evaluated again with the questions as they stood when it merged, and
  the entry records its answers, declared type, derived type and whether they
  agree. Earlier changes record only the type they declared. The certification
  package overview lists the log.
- **Reason:** the evaluations existed only as pull request descriptions and check
  runs, so there was no published, structured audit record a reader could fetch
  (SCN-CSO-MAR, SCN-CSO-HRM).
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Input:** the deploy job reads merged pull requests through the permission it
  already holds and writes them to a file; the descriptions are never
  interpolated into a shell command.
- **Published content:** descriptions are free text, so address literals, email
  addresses and account IDs are masked before publishing. The redaction gate
  scans the JSON and Markdown before upload.
- **Integrity:** a description can be edited after merge, so each entry carries
  the SHA-256 of the description it was evaluated from. The log is signed by the
  deploy workflow's keyless identity, like the rest of the package.
- **Fail-closed:** a pull request merged before the commit being built whose merge
  commit is not in its history, or a malformed input line, stops the build.

### Verification plan (post-implementation)

1. The deploy publishes `scn-evaluations.json` and `.md` with the signature.
2. The signature verifies against the deploy identity.
3. The number of entries equals the pull requests merged since the first SCN, up
   to the deployed commit, and no entry's declared and derived types disagree.
4. The published certification package overview lists the log.
5. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of 99294f3 (run 50312261321). The log was first published by the deploy of 895315f,
which stopped at the verifier check repaired under SCN-2026-050.

1. `scn-evaluations.json` and `.md` are served with their signature bundle.
2. `make -C infrastructure verify-published`, run from that commit, passes; the log
   is signed by the pinned deploy workflow on main.
3. The log has 451 entries, equal to the pull requests merged into main since
   2026-06-03 up to 99294f3 (counted separately from GitHub and git history), and
   0 disagreements between declared and derived types.
4. The published certification package overview lists the log.
