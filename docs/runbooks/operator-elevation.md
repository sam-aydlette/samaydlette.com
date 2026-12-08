# Runbook: writing to the account as the operator

The operator's IAM user (the `operators` group, `infrastructure/bootstrap/main.tf`)
can only read. Every write the operator makes, including every apply of the
bootstrap stack, goes through the `operator-admin` role:

- only the operator's user may assume it;
- only with an MFA code entered within the last hour;
- a session lasts at most one hour;
- it can change only what the bootstrap stack manages: its roles, groups, users,
  managed policy, OIDC provider, Config's service-linked role, the password
  policy, the distribution and its function and policies, the state bucket and
  lock table, the log delivery, the evidence alerts and the account guardrails.

It cannot attach a managed policy the stack does not attach, create a user the
stack does not declare, or give a user a console password. It can still write
an inline policy on the stack's roles and groups, which is IAM administration of
the trust root (DEC-026).

The CI roles are unaffected: deploys and the evidence nightly assume their own
OIDC roles.

## Set up the CLI profile (once)

Add to `~/.aws/config`, with the account ID and the ARN of your MFA device
(`aws iam list-mfa-devices`):

```
[profile operator-admin]
source_profile   = default
role_arn         = arn:aws:iam::<account-id>:role/operator-admin
mfa_serial       = <your MFA device ARN>
duration_seconds = 3600
```

The CLI and Terraform ask for the MFA code when a session starts and cache the
session until it expires.

## Write something

```
export AWS_PROFILE=operator-admin
aws sts get-caller-identity          # prompts for the code; shows the operator-admin role
```

Then follow the bootstrap stack's README (`infrastructure/bootstrap/README.md`)
as before. Unset `AWS_PROFILE` when done; the session ends on its own within the
hour.

Rotating an access key is also a write: run `aws iam create-access-key` and
`aws iam delete-access-key` under the profile.

## Break-glass

If the role is broken (a bad trust policy, a lost MFA device), sign in as the
root user, which has a hardware MFA device (SCN-2026-021). Repair the role,
then sign out. Root has no access keys.

## First rollout (SCN-2026-026)

The change that created the role also removed the group's write access. It is
applied in two steps, so the operator is never left without a write path.

1. **Additive apply, with your current credentials,** from a checkout synced to
   `origin/main`:

   ```
   cd infrastructure/bootstrap
   terraform plan    # must show 12 to add and 11 to destroy, nothing else
   terraform apply \
     -target=aws_iam_role.operator_admin \
     -target=aws_iam_role_policy.operator_admin_read \
     -target=aws_iam_role_policy.operator_admin_assessment_read \
     -target=aws_iam_role_policy.operator_admin_write \
     -target=aws_iam_role_policy.operators_evidence_alerts \
     -target=aws_iam_role_policy.operators_s3_bucket \
     -target=aws_iam_role_policy.operators_state_backend \
     -target=aws_iam_role_policy.operators_account_guardrails \
     -target=aws_iam_role_policy.operators_log_delivery \
     -target=aws_iam_group_policy.operators_read \
     -target=aws_iam_group_policy.operators_assume_admin \
     -target=aws_iam_group_policy.operators_state_read
   ```

   It should add 12 and destroy nothing.
2. **Test the role.** Set up the profile above, then:

   ```
   export AWS_PROFILE=operator-admin
   aws sts get-caller-identity
   terraform plan    # must show 11 to destroy (the group's old policies) and nothing else
   ```

   If the plan fails on a permission, stop: the role is missing a read. Your
   old credentials still work, so nothing is lost.
3. **Remove the standing writes, as operator-admin:** `terraform apply`, with
   `AWS_PROFILE` still set. It should destroy 11.
