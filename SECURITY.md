# Reporting a vulnerability

Report it privately through [GitHub's vulnerability reporting form](https://github.com/sam-aydlette/samaydlette.com/security/advisories/new). It needs a free GitHub account. Only the operator can see the report until it is published. Don't open a public issue or pull request for it.

## What to include

- Where the problem is: the address, file or resource
- The steps to reproduce it
- What someone could do with it

## What this covers

- samaydlette.com, and the evidence published under `/.well-known/`
- The Silk Reeling app at samaydlette.com/silk-reeling/
- The code, workflows and infrastructure in this repository

Services run by others, such as AWS and GitHub, have their own reporting programs.

## Please don't

- Run denial-of-service or load tests
- Read, change or delete anyone else's data
- Use social engineering, or test services run by others

## What to expect

One person runs this system as a proof of concept, so there is no promised response time and no bug bounty. A confirmed report is handled under the [incident response plan](docs/incident-response.md), and the finding is tracked in the published vulnerability report.
