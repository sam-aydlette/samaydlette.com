# Do serverless functions need a VPC?

**Short answer:** not for inbound traffic, if a managed service is the only way in. Outbound traffic is different: a
function outside a VPC can reach the internet, and this system accepts that risk.

Related: Restricting Network Traffic (KSI-CNA-RNT), which covers inbound **and** outbound traffic, and Using Logical
Networking (KSI-CNA-ULN).

This page explains a design. It does not say the KSIs are met: their current status, including any gap, is in the
[Security Decision Record](https://samaydlette.com/.well-known/security-decision-record.json).

## The choice

All three Lambda functions run outside a VPC (DEC-010).

- **Inbound:** a function has no address to connect to. The app is reached only through API Gateway, which requires a
  valid sign-in token and limits the request rate. The other two run on a schedule.
- **Between components:** there is no shared network to move across. Each function has its own role, and IAM decides
  what it can call.
- **Outbound:** limited by code and configuration only. By design, the compliance function calls AWS APIs, and the app
  function calls Cognito for its public signing keys. Nothing blocks or watches any other destination.

## The alternatives

| Option | What it adds | Why not here |
| --- | --- | --- |
| VPC with endpoints and no internet route | Blocks other destinations | Cost and upkeep; every AWS service used needs a route |
| VPC with a NAT gateway | A place to filter and log outbound traffic | About $45 a month, and it filters nothing by itself |

A VPC alone does not restrict outbound traffic. The route table, security groups, endpoint policies or a firewall do.

## What this does not protect against

- **Compromised function code or a bad dependency could send data anywhere.** The app function handles body landmarks,
  which this system treats as customer data. They are held in memory and not stored, but they could be sent out as
  they arrive.
- **It would not be noticed.** No check looks for unexpected outbound connections.
- The app function's role can only write its logs and decrypt its settings, so stolen role credentials expose little.
  That limits access to AWS, not to the internet.

## When this would be wrong for you

- **The function reaches something private**, such as a database or an internal API. Then it needs a VPC.
- **It handles real customer or federal data.** Restrict outbound traffic, or be ready to explain why code review and
  dependency scanning are enough.
- **The function stores data or holds secrets.** A compromise then exposes more than the requests in flight.
- **You run many third-party packages.** Each is a way for unexpected code to call out.
- **An agency requires its traffic to follow a set network path.**

## See it

`data/system/decisions.json` (DEC-010), `infrastructure/silk-reeling.tf` (the function, its role and its API), and
"Ingress and egress restriction" in `docs/architecture-decisions.md`.
