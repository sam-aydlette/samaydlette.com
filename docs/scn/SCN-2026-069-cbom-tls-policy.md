# SCN-2026-069 — Significant Change Notification & Security Impact Analysis
## The inventory carries the distribution's TLS policy

| | |
| --- | --- |
| **SCN ID** | SCN-2026-069 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-19, verified.** |
| **Date initiated** | 2026-12-18 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change fixes what the canonical inventory records for the CloudFront
distribution, so the Cryptographic Bill of Materials (SCN-2026-067) can describe
its TLS protocols. A change to what the inventory records is Adaptive.

It is not Transformative:
- no infrastructure, IAM or setting change;
- no new external party;
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the application stack reads the distribution as a data
  source, which exports no TLS policy; the bootstrap stack manages it. When the
  inventory merges the two entries it now carries the cryptographic attributes
  the first lacks (`tls_min_version` here) from the managing stack, instead of
  only its `managed_by` tag.
- **Reason:** the first published CBOM (deploy of d35bed3) recorded the gap
  "the inventory does not record its TLS policy" and so listed no TLS protocol.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Accuracy:** the policy comes from the bootstrap stack's state for the same
  distribution, matched by ARN. A test fails without the change.
- **Published content:** the inventory's distribution gains `tls_min_version`;
  the CBOM gains the TLS 1.3 and 1.2 protocols and drops the gap.

### Verification plan (post-implementation)

1. After the deploy, the published inventory's distribution records its TLS
   policy and the published CBOM records no gaps and lists both TLS protocols.
2. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-19, on the deploy of 0b01fa7 (run 50422620470).

1. The published inventory's distribution records its TLS policy, which
   matches the live distribution.
2. The published CBOM records no gaps and lists TLS 1.3 and TLS 1.2.
3. `make -C infrastructure verify-published`, run from that commit, passes.
