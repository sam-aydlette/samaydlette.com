# Can two apps share one account and one domain?

**Short answer:** yes, as one offering with one boundary, if you accept that they share an administrator, a deploy
pipeline and a browser origin. Separate roles keep the apps apart inside AWS. They don't separate the things both
apps depend on.

Related: Minimizing Attack Surface (KSI-CNA-MAT), which includes limiting lateral movement.

## The choice

A public static website and a signed-in app share one AWS account, one CloudFront distribution and one domain. They
are one offering inside one authorization boundary.

- **Shared on purpose:** the pipeline, gates, inventory, logging and evidence. A new app joins through
  `data/apps.json` and gets the same checks.
- **Separate:** the app has its own Lambda function, role, encryption key, log groups, API and user pool. Its role
  cannot read the website's buckets or the compliance function's key.
- **Builds are isolated.** App code is built in a job with no cloud credentials (`app-build.yml`), from an exact commit.
- **Scope follows the sharing.** The website holds no customer data, but it shares the app's web address, so
  `data/minimum-assessment-scope.json` gives that as a reason for including a resource.

## The alternatives

| Option | What it adds | What it costs |
| --- | --- | --- |
| A subdomain per app | A separate browser origin, so a script on the site can't read the app's session | Another certificate name, and sign-in and policy changes |
| An account per app, in an AWS Organization | A hard limit on what a compromise reaches, and guardrails above each account | A management account, central sign-in, and a pipeline that spans accounts |
| Two boundaries | Each app is assessed alone | Two sets of evidence, and a documented connection for anything shared |

DEC-045 records why there is no AWS Organization: one holding only this account would add no guardrail.

## What this does not protect against

- **A script flaw on the website reaches the app.** Browsers separate sites by origin, not by path. The app keeps its
  sign-in token in session storage, so a malicious script on any page of the site could read it in the same tab. The
  security policy allows only the site's own scripts, which makes this harder, not impossible.
- **One deploy role changes both apps.** A compromised deploy affects everything.
- **They share account limits.** The account's Lambda concurrency is too low to reserve any for either workload, so
  one can slow the other.

## When this would be wrong for you

- **The apps have different impact levels.** The shared parts must meet the higher one.
- **Different teams own them,** or one team shouldn't be able to change the other's app.
- **One app shows content you don't control,** such as user uploads or third-party scripts. Give it its own origin.
- **Customers need to buy, authorize or retire them separately.**

## See it

`data/apps.json`, `infrastructure/silk-reeling.tf`, `infrastructure/bootstrap/cloudfront.tf` (paths and security
policies), and `data/system/decisions.json` (DEC-042, DEC-043, DEC-045).
