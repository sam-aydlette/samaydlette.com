# SCN-2026-029 — Significant Change Notification & Security Impact Analysis
## VDR report ID: never one the redaction gate mistakes for an account ID

| | |
| --- | --- |
| **SCN ID** | SCN-2026-029 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-12, verified.** |
| **Date initiated** | 2026-12-12 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

A change to an evidence generator (`scripts/build-vdr-report.py`), so the
security impact analysis gives Adaptive; no recurring category fits.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the VDR's random `report_id` (uuid4) is drawn again
  while the publication redaction check (`scripts/_redact.py`) flags it.
- **Reason:** about 0.4% of uuid4 values end in twelve decimal digits. The
  redaction gate refuses those as a possible AWS account ID, and the VDR, the
  detail report, the accepted-vulnerabilities report and the history all
  carry the ID. That stopped the deploy of 68afcfb (2026-12-12) with nothing
  published.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Gate:** unchanged; it still refuses any twelve-digit run.
- **Published content:** unchanged apart from the random ID's value.
- **New failure mode:** none.
- **Cost:** none.

### Verification plan (post-implementation)

1. The next deploy and evidence nightly publish a VDR whose `report_id`
   passes the redaction gate.
2. `make verify-published` passes.

## 4. Verification and closure

Verified 2026-12-12:

1. The deploy of 62cb9cc published a VDR (13:32Z) whose `report_id` passes
   the redaction check, and the evidence nightly that followed it passed and
   published one (13:40Z) that does too.
2. `make verify-published`: PASS.
