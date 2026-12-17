# SCN-2026-044 — Significant Change Notification & Security Impact Analysis
## The VDR trend names its open-finding counts for what they count

| | |
| --- | --- |
| **SCN ID** | SCN-2026-044 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-17, verified.** |
| **Date initiated** | 2026-12-17 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change alters the shape of a published compliance artifact, the
vulnerability trend (`/.well-known/vdr-trend.json`), so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external tool or feed;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the trend's `total_findings` and `by_pain` become
  `open_findings` and `open_by_pain` (schema 2.0.0). Points written under the
  old names are renamed on load, so the series keeps one shape.
- **Reason:** both fields count open findings only. With every finding
  dispositioned they read 0, which a reader takes as "no findings".
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Values unchanged:** every point keeps its date and counts; only two field
  names change. No rating, gate, decision or rule status changes.
- **Readers:** the trust center reads only `risk_accepted` from the trend. An
  outside reader of the old names needs the new ones.

### Verification plan (post-implementation)

1. After the deploy, the published trend has `schema_version` 2.0.0 and every
   point carries `open_findings` and `open_by_pain`, with no `total_findings`
   or `by_pain`.
2. The published trend keeps every point it had before the deploy.
3. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-17, on the deploy of 8b5f8c6 (run 50127055147):

1. The published trend has `schema_version` 2.0.0, and every one of its 154
   points carries `open_findings` and `open_by_pain`; none carries
   `total_findings` or `by_pain`.
2. The series is unbroken from its first backfilled point (2026-05-08) to the
   deploy date.
3. `make -C infrastructure verify-published`, run from that commit, passes.
