# SCN-2026-089 — Significant Change Notification & Security Impact Analysis
## The app serves its pose runtime itself, and vulnerability reports get a private form

| | |
| --- | --- |
| **SCN ID** | SCN-2026-089 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Open** |
| **Date initiated** | 2026-12-23 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Stops using one external service and changes how vulnerabilities are reported.

It is not Transformative:
- no infrastructure or IAM change;
- no new external party: GitHub is already in the boundary;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** The Silk Reeling app is built from a commit that serves
  the MediaPipe pose runtime from the app itself and not from jsDelivr.
  security.txt names GitHub's private vulnerability reporting form as the one
  contact, in place of a LinkedIn profile, and SECURITY.md is the disclosure
  policy.
- **Reason:** The runtime runs beside the camera feed and was not checked against
  a hash. The only reporting contact was a LinkedIn profile.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Third-party exposure:** lower. The runtime comes from the npm package the
  lockfile pins by hash. The pose model still comes from Google's bucket and is
  still checked against a SHA-256.
- **Follow-up:** the app's Content-Security-Policy stops allowing jsDelivr when the
  operator applies the bootstrap stack, and jsDelivr leaves the inventory and the
  Minimum Assessment Scope on the next deploy.
- **Vulnerability reports:** a report on GitHub is private until published. It
  needs a GitHub account. There is no other way to report.

### Verification plan (post-implementation)

1. The served app loads the runtime from samaydlette.com and makes no request to
   jsDelivr.
2. The served security.txt and its policy link match the repository.
3. After the follow-up is applied, the app's Content-Security-Policy does not name
   jsDelivr, and it leaves the inventory and the Minimum Assessment Scope.
4. `verify-published` passes.
