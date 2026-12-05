# SCN-2026-018 — Significant Change Notification & Security Impact Analysis
## FedRAMP class read from the system profile (FRC-CSO-FCP)

| | |
| --- | --- |
| **SCN ID** | SCN-2026-018 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-04, verified.** |
| **Date initiated** | 2026-12-04 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

Changes where the compliance engine and the triage policy get the FedRAMP
class: from `data/system-profile.json` instead of a constant in code. The
class, and so every timeframe and applicable rule, is unchanged. That is more
than routine-recurring maintenance, so it is Adaptive.

It is not Transformative:
- no new service, data flow, interconnection or AWS resource;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - `scripts/_rules.py` reads the class from the system profile and stops on
    anything but Class A to D. The applicable rules, remediation timeframes,
    maximum period and evaluation window follow it.
  - `policies/triage.rego` takes the class as input and reports an error
    without one; `scripts/_triage.py` and `scripts/build-vdr-report.py` pass
    it in. The VDR's class field and messages follow it.
  - Tests show another class changes the timeframes, windows and applicable
    rules, and that a bad profile value stops the build.
  - FRC-CSO-FCP stays Not Demonstrated: the profile is identified, but not
    every relevant practice is applied yet.
- **Reason:** the class was a constant in code and in the policy, so the
  profile did not actually drive anything.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **No new exposure.** No infrastructure, IAM, network or data-flow change.
- **Gate effect:** none on today's results; the class is still C. The triage
  policy now errors, so the build stops, if the class is missing or not in the
  rules.
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy:
   - the published VDR's class and timeframes are unchanged;
   - the published SDR's counts are unchanged;
   - `make verify-published` passes.

## 4. Verification and closure

The verification plan passed on 2026-12-04, for #658. The pull requests were deployed together, as `182c15e` (with the dependency updates #651, #652 and #653), on 2026-12-04; the earlier merges' deploy runs were cancelled before their deploy job, so this was the first deploy of each. A first attempt at `e30f7b1` stopped at the pre-apply detection gate because the Dependabot alerts token had expired; nothing was applied or published, and the operator replaced the token.

1. The published VDR's class is C and its timeframes are unchanged.
2. The SDR's counts changed only by the four rules above; FRC-CSO-FCP stays Not Demonstrated (operator decision, 2026-12-04: Impractical once no applicable rule is Not Demonstrated).
3. `make verify-published` passed.
