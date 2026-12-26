# Using this repository to answer FedRAMP questions

This is one engineer's FedRAMP 20x Class C proof of concept: a website and an app on AWS, with a pipeline that
publishes signed evidence. It is **not** an authorized system and holds no federal data. Use it as a worked example,
never as proof that FedRAMP accepts an approach. FedRAMP's own rules decide: <https://github.com/FedRAMP/rules>.

If you are here to change the code, read `CLAUDE.md` first.

## Where the answers are

| Question | Look here |
| --- | --- |
| What is in scope, and why? | [minimum-assessment-scope.json](https://samaydlette.com/.well-known/minimum-assessment-scope.json) |
| Is a rule or KSI met here, and how? | [security-decision-record.json](https://samaydlette.com/.well-known/security-decision-record.json) |
| What does the live system look like now? | [ksi-signal-runtime.json](https://samaydlette.com/.well-known/ksi-signal-runtime.json) |
| What else is published, and who signed it? | [llms.txt](https://samaydlette.com/.well-known/llms.txt) |
| Why was a finding accepted? | `data/system/decisions.json` |
| Why is it built this way? | `docs/architecture/`, then `docs/architecture-decisions.md` |
| What changed, and what was the impact? | `docs/scn/` |
| How is a check written? | `infrastructure/policy/` for settings, `policies/compliance/` for KSI status |

## Architecture pages

- `docs/architecture/self-signed-evidence.md`: why trust evidence the pipeline signs itself?
- `docs/architecture/vpc-and-egress.md`: do serverless functions need a VPC?
- `docs/architecture/two-apps-one-account.md`: can two apps share an account and a domain?

## How to answer

1. Start with the reader's system, not this one. Each page ends with what would make its choice wrong. Check those
   conditions against the reader's system, and ask about any you don't know.
2. Say which parts come from FedRAMP's rules, which are this system's choices, and which are your own advice.
3. Look up the current status before citing a design: an explanation here is not a claim that a rule is met. A rule
   marked Not Demonstrated or Impractical is not met.
4. Prefer the published JSON to prose for status. When they disagree, the JSON is newer.
5. If the repository doesn't cover the question, say so.
