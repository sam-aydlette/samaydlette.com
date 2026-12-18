# SCN-2026-047 — Significant Change Notification & Security Impact Analysis
## Only the runtime signs with the runtime signing key

| | |
| --- | --- |
| **SCN ID** | SCN-2026-047 |
| **System** | samaydlette.com (FedRAMP 20x Class C proof of concept; not an authorized system) |
| **SCN type** | **Adaptive** (`SCN-ADP`) |
| **Status** | **Closed 2026-12-18, verified.** |
| **Date initiated** | 2026-12-17 |
| **Approver** | Sam Aydlette — System Owner / Authorizing Operator |

## 1. Categorization (SCN-CSO-EVA)

The change tightens the key policy of the key that signs the runtime KSI signal
and adds a plan-time gate rule. That changes a security control, so it is
Adaptive.

It is not Transformative:
- no new component, service or external party;
- no IAM widening (a Deny is added);
- no federal data;
- no customer-responsibility or class change.

## 2. Required information (SCN-CSO-INF)

- **Short description:** the runtime signing key's policy denies `kms:Sign` to
  every principal but the runtime Lambda role. A new OPA rule
  (`signing_key_signer_not_pinned`) fails the plan gate for any signing key that
  this system signs with and that does not name its one signer.
- **Reason:** the key policy delegated everything to IAM. Only the runtime role
  held `kms:Sign` (checked with the IAM policy simulator for every role and user,
  2026-12-17), but any principal able to change IAM could have granted itself
  signing, and a forged runtime signal would still verify against the pinned key.
- **Customer impact:** none. There are no agency customers.

## 3. Security impact analysis

- **Signing:** unchanged for the runtime Lambda; every other principal, the
  account root user included, can no longer sign with this key.
- **Key management:** unchanged (root-enabled, IAM-governed); the Deny names only
  `kms:Sign`, so the key cannot be locked out.
- **Out of scope:** the DNSSEC key-signing key (signed with by the Route 53
  service); a live read of the key policy (the runtime role holds no
  `kms:GetKeyPolicy`, and adding it would widen IAM).

### Verification plan (post-implementation)

1. The deploy applies one in-place change, to the key policy.
2. The IAM policy simulator still allows `kms:Sign` for the runtime Lambda role
   only, and the live key policy carries the Deny.
3. The next runtime signal is signed and verifies against the pinned key.
4. `make -C infrastructure verify-published` passes.

## 4. Verification and closure

Verified 2026-12-18, on the deploy of bff6c20 (run 50178386213):

1. The apply changed the key policy in place. It also changed the runtime
   Lambda's code, because its package embeds the compiled `infrastructure/policy/`
   directory and this change added `kms.rego` there, and the environment blocks
   of the three Lambdas, which every deploy's plan shows. Nothing was added or
   destroyed.
2. The live key policy carries the `OnlyTheRuntimeSigns` Deny. The IAM policy
   simulator, given the live key policy, allows `kms:Sign` for the runtime Lambda
   role only: every other role and user in the account gets an explicit deny.
3. The runtime signal signed after the apply verifies against the published
   public key, which matches the live key.
4. `make -C infrastructure verify-published`, run from that commit, passes.
