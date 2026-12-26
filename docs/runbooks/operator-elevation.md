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
  lock table, the log delivery, the evidence alerts, the account guardrails and
  the lock on the audit log.

It cannot attach a managed policy the stack does not attach, create a user the
stack does not declare, or give a user a console password. It can still write
an inline policy on the stack's roles and groups, which is IAM administration of
the trust root (DEC-026).

The CI roles are unaffected: deploys and the evidence nightly assume their own
OIDC roles.

## Set up the CLI profile (once)

The role needs a 6-digit MFA code from an authenticator app (a virtual MFA
device; the operator uses Duo Mobile). AWS accepts only such a code when the CLI
assumes a role: a FIDO security key or passkey works in the console only. A
6-digit code can be phished, so this MFA is not phishing-resistant.

Add to `~/.aws/config`, with the account ID, the ARN of your MFA device
(`aws iam list-mfa-devices`), and as `source_profile` the profile that holds
your access keys:

```
[profile operator-admin]
source_profile   = <profile with your access keys>
role_arn         = arn:aws:iam::<account-id>:role/operator-admin
mfa_serial       = <your MFA device ARN>
duration_seconds = 3600
```

The CLI asks for the MFA code when a session starts and caches the session
until it expires.

## Write something

```
export AWS_PROFILE=operator-admin
aws sts get-caller-identity          # prompts for the code; shows the operator-admin role
```

Terraform cannot prompt for an MFA code. Before running it, export the role's
session into the environment, and clear it when done:

```
unset AWS_PROFILE
eval "$(aws configure export-credentials --profile operator-admin --format env)"
aws sts get-caller-identity          # shows the operator-admin role
# ... terraform plan / apply, following infrastructure/bootstrap/README.md ...
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
```

Run every bootstrap `terraform plan` this way too. The standing credentials
cannot read everything the stack manages (the log delivery and the state
bucket's and lock table's settings), so a plan run with them fails partway.

Rotating an access key is also a write: run `aws iam create-access-key` and
`aws iam delete-access-key` under the profile. An active key older than 90 days
fails the runtime emitter's daily check, which blocks the next deploy: create
the new key, move whatever uses it over, and delete the old one. The next daily
run clears the block; it needs no deploy.

## Break-glass

If the role is broken (a bad trust policy) or the MFA device is lost, sign in
as the root user, which has a hardware MFA device (SCN-2026-021). Repair the
role, or remove the lost device from the operator's user and assign a new one,
then sign out. Root has no access keys. Each root sign-in becomes a GuardDuty
finding that fails the vulnerability gate until a decision record accepts it
(DEC-050, DEC-052).

## Changing the operators group's inline policies

A group's inline policies share a 5,120-byte limit. When a change both adds and
removes group policies, apply the removals first (`-target`), then the
additions, or the apply fails with `LimitExceeded`. The first rollout hit this
(SCN-2026-026, section 4).
