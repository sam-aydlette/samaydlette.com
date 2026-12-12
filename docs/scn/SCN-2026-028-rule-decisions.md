# SCN-2026-028 — Significant Change Notification & Security Impact Analysis
## Rule decisions: governed check vectors in force, and eight rule records decided

| | |
| --- | --- |
| **SCN ID** | SCN-2026-028 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-12, verified.** |
| **Date initiated** | 2026-12-11 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The operator's decisions put the 27 governed CVSS vectors for configuration
checks in force, which changes how the VDR evaluates exploitability, and
decide eight rule records, which changes published statuses. Both change what
the compliance engine publishes, so it is Adaptive.

It is not Transformative:
- no infrastructure, IAM, data flow or interconnection change;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:**
  - **Check vectors** (`infrastructure/schemas/check-vectors.json`): each of
    the 27 vectors carries the operator's decision (2026-12-11; review by
    2027-11-03). The VDR builder applies a vector only when it is in force, so
    from the next build configuration findings are evaluated with them.
  - **Rule records** (`data/frr-records.json`), each AI-drafted and decided by
    the operator on 2026-12-11:
    - Implemented: VER-EVA-ELX (exploitability), VER-EVA-EPA (PAIN, with
      `vdr-pain-config.json` v1.3 adopted as the method), VDR-CSO-DFR (design
      for resilience), CDS-CSO-RPS and CCM-OCR-RPS (the determination that
      public sharing will not likely harm the offering).
    - Not Applicable: FRC-CSO-POP (no certification of either type is
      sought) and VER-RPT-RPD (no agency for a disclosure decision to
      protect).
    - Impractical, `one-person`: CCM-QTR-SCR (no Quarterly Review is held).
- **Reason:** the records said "Not built in this repository yet" although the
  mechanisms ran and only the decisions were missing; VER-RPT-RPD's rationale
  said detail was withheld when nothing is.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Exploitability:** recomputed from the live findings before the change,
  24 of 88 assessed configuration findings stop being likely exploitable
  (no direct impact: their vector has no confidentiality, integrity or
  availability impact); the rest stay likely exploitable. The recompute
  matched the published LEV values exactly before the change.
- **PAIN:** the vectors only lower impact, so PAIN stays the same or drops.
  The exact change is taken from the deploy, because the published PAIN
  includes mitigation reductions a local recompute did not reproduce.
- **Rule counts:** Implemented 31 to 36, Not Demonstrated 57 to 49,
  Impractical 37 to 38, Not Applicable 15 to 17; Partially Implemented stays 14.
- **New failure mode:** a vector past its review date stops applying, and the
  finding falls back to the no-vector path (likely exploitable).
- **Cost:** none.

### Verification plan (post-implementation)

1. After the deploy, the published VDR carries `governed-check-vector` on the
   configuration findings, and the LEV change matches section 3; PAIN before
   and after is recorded here.
2. The trust center and SDR show the rule counts in section 3.
3. `make verify-published` passes.

## 4. Verification and closure

Verified 2026-12-12 against the deploy of 68afcfb (#686). The first run's
publication redaction gate refused it: the VDR's random report ID ended in
twelve digits (fixed in #689, SCN-2026-029). The re-run published.

1. **VDR:** 46 of the 88 assessed configuration findings carry a governed
   vector. 24 are no longer likely exploitable (no direct impact), 1 is likely
   exploitable by the floor, and the other 63 stay likely exploitable (no
   score), as section 3 predicted. PAIN across the 88, before and after:
   N1 14 to 57, N2 69 to 30, N3 5 to 1.
2. **Trust center:** rules 36 Implemented, 14 Partially Implemented, 49 Not
   Demonstrated, 38 Impractical, 17 Not Applicable; KSIs unchanged. **SDR:**
   36 Implemented, 14 Partially Implemented, 87 Not Implemented, 17 with no
   status.
3. `make verify-published`: PASS.
