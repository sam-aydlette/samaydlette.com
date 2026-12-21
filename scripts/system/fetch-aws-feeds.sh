#!/usr/bin/env bash
# Fetch the AWS-native detection feeds into the current directory: the
# platform-specific half of the detection inputs. The cloud-agnostic half is
# scripts/system/fetch-detection-feeds.sh. scripts/system/aws-findings-adapter.py turns what
# this writes into normalized findings (infrastructure/schemas/findings.schema.json),
# the only form the VDR build reads; a stack on another platform supplies its
# own fetch script and adapter instead of these two.
#
# As in fetch-detection-feeds.sh, it never substitutes an empty document: a
# fetch that fails leaves no file and writes <file>.error, which
# scripts/system/detection-gate.py (G7) turns into a failure. It always exits 0.
#
# Environment:
#   AWS_REGION          where IAM Access Analyzer's analyzer and Inspector run
#   ANALYZER_NAME       the external-access analyzer (infrastructure/security-services.tf)
#   (Security Hub and GuardDuty run in AWS_REGION too.)
#
# Each feed is wrapped with the service's own status, so the gate can refuse an
# empty findings list from a service that is off or not covering the Lambdas.
# Suppressed (Inspector) and archived (Access Analyzer) findings are fetched with
# the active ones: a decision about a finding lives only in data/system/decisions.json,
# never in an AWS suppression or archive rule.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_fetch-common.sh
source "$here/_fetch-common.sh"

rm -f inspector-findings.json* access-analyzer-findings.json* security-hub-findings.json* guardduty-findings.json*

# Amazon Inspector (Lambda standard scanning): the account's scan status, what it
# covers, and every finding not closed.
region="${AWS_REGION:-us-east-2}"
if aws inspector2 batch-get-account-status --region "$region" --output json > inspector-status.json 2> aws.stderr \
    && aws inspector2 list-coverage --region "$region" --output json > inspector-coverage.json 2>> aws.stderr \
    && aws inspector2 list-findings --region "$region" --output json \
         --filter-criteria '{"findingStatus":[{"comparison":"EQUALS","value":"ACTIVE"},{"comparison":"EQUALS","value":"SUPPRESSED"}]}' \
         > inspector-list.json 2>> aws.stderr \
    && jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
         --slurpfile s inspector-status.json --slurpfile c inspector-coverage.json --slurpfile f inspector-list.json \
         '{fetched_at: $at, account: ($s[0].accounts[0] // null),
           coverage: ($c[0].coveredResources // null), findings: ($f[0].findings // null)}' > inspector-findings.json; then
  echo "Inspector: $(jq '.findings | length' inspector-findings.json) finding(s), $(jq '.coverage | length' inspector-findings.json) resource(s) covered."
else
  fail inspector-findings.json "Inspector API: $(tr '\n' ' ' < aws.stderr)"
fi
rm -f inspector-status.json inspector-coverage.json inspector-list.json

# IAM Access Analyzer (external access): the analyzer itself, and every finding
# not resolved. ListFindings (not V2) is used because its summaries name the
# principal, the actions and the condition the decision is about.
analyzer="${ANALYZER_NAME:-samaydlette-com-external-access}"
if aws accessanalyzer get-analyzer --region "$region" --analyzer-name "$analyzer" --output json \
       > analyzer.json 2> aws.stderr \
    && arn=$(jq -er '.analyzer.arn' analyzer.json) \
    && aws accessanalyzer list-findings --region "$region" --analyzer-arn "$arn" --output json \
         --filter '{"status":{"eq":["ACTIVE","ARCHIVED"]}}' > analyzer-list.json 2>> aws.stderr \
    && jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --slurpfile a analyzer.json --slurpfile f analyzer-list.json \
         '{fetched_at: $at, analyzer: ($a[0].analyzer // null), findings: ($f[0].findings // null)}' \
         > access-analyzer-findings.json; then
  echo "Access Analyzer: $(jq '.findings | length' access-analyzer-findings.json) finding(s)."
else
  fail access-analyzer-findings.json "Access Analyzer API: $(tr '\n' ' ' < aws.stderr)"
fi
rm -f analyzer.json analyzer-list.json

# AWS Security Hub CSPM (the NIST SP 800-53 r5 standard only): the hub, its
# enabled standards, and every failed control finding Security Hub itself
# produced. Findings other services forward to it (Inspector, GuardDuty, Access
# Analyzer) are left out: each is fetched from its own service. Suppressed
# findings are fetched with the rest, as above.
if aws securityhub describe-hub --region "$region" --output json > sh-hub.json 2> aws.stderr \
    && aws securityhub get-enabled-standards --region "$region" --output json > sh-standards.json 2>> aws.stderr \
    && aws securityhub get-findings --region "$region" --output json \
         --filters '{"ProductName":[{"Value":"Security Hub","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}],"ComplianceStatus":[{"Value":"FAILED","Comparison":"EQUALS"}]}' \
         > sh-list.json 2>> aws.stderr \
    && jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
         --slurpfile h sh-hub.json --slurpfile s sh-standards.json --slurpfile f sh-list.json \
         '{fetched_at: $at, hub: ($h[0] // null), standards: ($s[0].StandardsSubscriptions // null),
           findings: ($f[0].Findings // null)}' > security-hub-findings.json; then
  echo "Security Hub: $(jq '.findings | length' security-hub-findings.json) failed control finding(s)."
else
  fail security-hub-findings.json "Security Hub API: $(tr '\n' ' ' < aws.stderr)"
fi
rm -f sh-hub.json sh-standards.json sh-list.json

# Amazon GuardDuty: the account's detector, and every finding it holds, archived
# ones included (as above). GetFindings takes at most 50 IDs per call.
guardduty_findings() {  # guardduty_findings DETECTOR: every finding, as one array in gd-list.json
  local ids n=0 chunks=()
  # Read from a file, not a process substitution, so a jq failure fails the fetch.
  jq -r '.FindingIds as $f | range(0; $f | length; 50) as $i | $f[$i:$i + 50] | join(" ")' \
    gd-ids.json > gd-chunks.txt || return 1
  while read -r ids; do
    n=$((n + 1))
    # shellcheck disable=SC2086  # the IDs are split into arguments on purpose
    aws guardduty get-findings --region "$region" --detector-id "$1" --finding-ids $ids \
      --output json > "gd-chunk-$n.json" 2>> aws.stderr || return 1
    chunks+=("gd-chunk-$n.json")
  done < gd-chunks.txt
  # /dev/null first, so no findings at all is an empty array, not a read of stdin.
  jq -n '[inputs | .Findings[]]' /dev/null "${chunks[@]}" > gd-list.json
}
detector=$(aws guardduty list-detectors --region "$region" --query 'DetectorIds[0]' --output text 2> aws.stderr)
if [ -n "$detector" ] && [ "$detector" != None ] \
    && aws guardduty get-detector --region "$region" --detector-id "$detector" --output json > gd-detector.json 2>> aws.stderr \
    && aws guardduty list-findings --region "$region" --detector-id "$detector" --output json > gd-ids.json 2>> aws.stderr \
    && guardduty_findings "$detector" \
    && jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --slurpfile d gd-detector.json --slurpfile f gd-list.json \
         '{fetched_at: $at, detector: ($d[0] // null), findings: ($f[0] // null)}' > guardduty-findings.json; then
  echo "GuardDuty: $(jq '.findings | length' guardduty-findings.json) finding(s)."
else
  { [ -n "$detector" ] && [ "$detector" != None ]; } || echo "no GuardDuty detector in $region" >> aws.stderr
  fail guardduty-findings.json "GuardDuty API: $(tr '\n' ' ' < aws.stderr)"
fi
rm -f gd-detector.json gd-ids.json gd-chunks.txt gd-list.json gd-chunk-*.json aws.stderr
exit 0
