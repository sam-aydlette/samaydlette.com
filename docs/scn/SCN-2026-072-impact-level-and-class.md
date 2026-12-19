# SCN-2026-072 — Significant Change Notification & Security Impact Analysis
## The impact level and the FedRAMP class are stated as two facts

| | |
| --- | --- |
| **SCN ID** | SCN-2026-072 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-19 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

This change corrects how the published artifacts and the Trust Center state
the system's categorization. The FIPS 199 impact level (Moderate) and the
FedRAMP 20x class (Class C, an assurance level) were written as if they were
equivalent. They are now stated separately, and the reconciliation gate never
reads a class as an impact level.

The categorization itself is unchanged, so this is Adaptive. It is not
Transformative:
- no infrastructure or IAM change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `data/system-profile.json` states "FIPS 199 Moderate impact; FedRAMP 20x
    Class C certification requirements". It also records who approved the
    categorization: the operator, acting as a simulated Authorizing Official.
    The approval date was not recorded, so it is published as null (a gap).
  - The KSI signal carries both fields.
  - The offering's services state "FIPS 199 Moderate".
  - Reconciliation invariant (d) no longer maps "Class C" to Moderate.
  - The Trust Center lede states the two facts separately.
- **Reason:** precision. A FedRAMP 20x class is an assurance level, not a
  FIPS 199 impact level.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Gate (d):** it now fails when an artifact puts a class in an impact field.
  A test shows a "Class C" impact level fails against the expected Moderate,
  and that test fails on the old gate.
- **Unchanged:** the impact level, the class, the FedRAMP rules applied and
  every timeframe.

### Verification plan (post-implementation)

1. The deploy's reconciliation gate passes, including invariant (d).
2. The published KSI signal's categorization carries the new canonical string,
   the approver, and a null approval date.
3. The published certification package overview lists each service as
   "FIPS 199 Moderate", and the Trust Center lede states the two facts
   separately.
4. `make -C infrastructure verify-published` passes.
