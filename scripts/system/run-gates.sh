#!/usr/bin/env bash
# The gates and the VDR build, with the inputs every workflow passes.
#
# Usage:
#   run-gates.sh stage STAGE        (any directory; `make gates STAGE=...`)
#   run-gates.sh detection | kev    (from infrastructure/)
#   run-gates.sh vdr [EXTRA BUILDER ARGS...]   (from infrastructure/; both halves below)
#   run-gates.sh findings           (from infrastructure/; the system half: collect)
#   run-gates.sh vdr-report [EXTRA BUILDER ARGS...]   (from infrastructure/; the package half: evaluate)
#   run-gates.sh ksi | vuln | claims | freshness   (from infrastructure/)
#   run-gates.sh reconcile [system|package|trust]   (from infrastructure/; every layer, in order, without one)
#   run-gates.sh redaction [FILES...]   (from infrastructure/)
#   run-gates.sh fedrampid [FILES...]   (from infrastructure/)
#   run-gates.sh accessibility [SITE_DIR]   (from infrastructure/)
#   run-gates.sh pages              (from infrastructure/)
#   run-gates.sh github             (GitHub settings, VDR-TFR-MVX; needs GITHUB_TOKEN in CI)
#   run-gates.sh scg GUIDE SETTINGS (live settings against the Secure Configuration Guide, SCG-ENH-CMP; needs GITHUB_TOKEN in CI)
#
# `stage` runs every gate the gate register (infrastructure/schemas/gate-modes.json)
# lists for STAGE with a `run` script, from infrastructure/ (where the workflows
# gather gate inputs), the same way locally and in CI. It runs them all, then
# fails if any failed. At pre-apply it skips checks also listed for pr, which the
# jobs the deploy needs already ran on the same commit. Covered checks and checks
# with no `run` yet are named on stderr.
#
# The deploy and the nightly gather the same detection inputs under the same
# names, so the argument lists live here once. The per-tree Grype files come
# from the app manifest (APPS_MANIFEST, default data/apps.json), the same list
# scripts/system/scan-sca.sh scanned. Each workflow adds only what differs: the deploy
# passes its OPA results to the VDR, the nightly the published inventory.
#
# ksi, vuln, claims and reconcile are the deploy's post-apply gates over the
# artifacts it built; redaction is its pre-publish gate over exactly what it
# uploads. reconcile expects the commit in EXPECT_COMMIT (the deploy passes its
# own), or HEAD locally. They run under PYTHON (default python3). redaction
# scans FILES when given (the nightly's own set), else what the deploy uploads.
# fedrampid is a pre-publish and nightly gate: every certification-data report
# built here carries the offering's FedRAMP ID (CDS-CSO-FID).
# freshness is the nightly's: the served VDR is the one this run built.
# pages is the nightly's too: every page the verified inventory lists is served
# with the hash the inventory recorded (VDR-TFR-MVX).
# accessibility is a pre-publish gate over the Trust Center as a visitor sees it, which
# the static scan in scripts/system/terraform-plan.sh cannot: the page renders from
# data. It serves the site with this run's built artifacts under /.well-known/
# (the deploy's upload list) on 127.0.0.1, scans /trust/ once its loading
# notice is hidden, and evaluates the facts with the same accessibility policy
# and context. SITE_DIR, when given, is served as it is (the test fixtures).
#
# When GATE_RESULTS_FILE is set, each gate run appends {run, result, at} to it
# as one JSON line; scripts/lib/_gates.py status reads it into per-check results
# for the status beacon. vdr and vdr-report record the one result of the VDR build,
# which the register's vdr checks report (reported_by); findings records it only when
# it fails, since nothing has been evaluated yet.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="${APPS_MANIFEST:-$here/../../data/apps.json}"

if [ "$#" -lt 1 ]; then
  echo "usage: $0 stage STAGE | detection | kev | findings | vdr [args...] | vdr-report [args...] | ksi | vuln | claims | reconcile [layer] | redaction [files...] | fedrampid | freshness | accessibility [site-dir] | pages | github | scg GUIDE SETTINGS" >&2
  exit 2
fi
cmd="$1"
shift

# A gate's result, for the status beacon. The run is a fixed string from this
# script or the register, never user input.
record() {
  [ -n "${GATE_RESULTS_FILE:-}" ] || return 0
  local result=fail
  [ "$2" -eq 0 ] && result=pass
  printf '{"run": "%s", "result": "%s", "at": "%s"}\n' "$1" "$result" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >> "$GATE_RESULTS_FILE"
}
case "$cmd" in
  detection|kev|vdr|ksi|vuln|claims|reconcile|redaction|fedrampid|freshness|accessibility|pages|github|scg)
    trap 'record "scripts/system/run-gates.sh $cmd" $?' EXIT ;;
  vdr-report)
    trap 'record "scripts/system/run-gates.sh vdr" $?' EXIT ;;
  findings)
    trap 'rc=$?; [ "$rc" -eq 0 ] || record "scripts/system/run-gates.sh vdr" "$rc"' EXIT ;;
esac

# The system half of the VDR: the scanners' output as one normalized file.
collect_findings() {
  # The AWS-native findings reach the build only as normalized findings, the
  # input any platform's adapter writes (infrastructure/schemas/findings.schema.json).
  # A stack on another platform swaps this line, and fetch-aws-feeds.sh, for its own.
  python3 "$here/aws-findings-adapter.py" --inspector inspector-findings.json \
    --access-analyzer access-analyzer-findings.json --security-hub security-hub-findings.json \
    --guardduty guardduty-findings.json --output aws-findings.json
  # The system's scanner findings are collected first (system layer); the
  # report evaluates them (package layer). --opa names the plan's OPA results,
  # which only the deploy writes; absent, they are an empty finding set.
  python3 "$here/collect-findings.py" \
    --opa validations.json \
    --checkov checkov-results.sarif \
    --dependabot dependabot-alerts.json \
    --grype grype.json \
    --zap zap-report.json \
    --findings aws-findings.json \
    --output "$here/../../build/system/findings.json"
}

# The package half: the report that evaluates them.
build_vdr() {
  python3 "$here/../package/build-vdr-report.py" \
    --collected "$here/../../build/system/findings.json" \
    --checkov-yaml ../.checkov.yaml \
    --previous-vdr previous-vdr-report.json \
    --kev kev-catalog.json \
    --epss epss-scores.csv.gz \
    --detection detection.json \
    --conformance conformance-results.json \
    --runtime-signal ksi-signal-runtime.json \
    --output vdr-report.json \
    "$@"
}

case "$cmd" in
  stage)
    [ "$#" -eq 1 ] || { echo "run-gates: stage takes one argument (pr, pre-apply, post-apply, pre-publish, nightly)" >&2; exit 2; }
    py="${PYTHON:-python3}"
    # The gates run from infrastructure/: make a relative interpreter path absolute first.
    case "$py" in */*) py="$(cd "$(dirname "$py")" && pwd)/$(basename "$py")" ;; esac
    export PYTHON="$py"
    root="$here/../.."
    listed=$("$py" "$here/../lib/_gates.py" "$here/../../infrastructure/schemas/gate-modes.json" stage "$1") || exit 1
    [ -n "$listed" ] || { echo "::error::the gate register lists no runnable gate for stage $1" >&2; exit 1; }
    failed=()
    while IFS= read -r run; do
      echo "== $run"
      read -r script sub <<< "$run"
      case "$script" in
        *.sh) (cd "$root/infrastructure" && bash "$root/$script" ${sub:+"$sub"}) || failed+=("$run") ;;
        *)    rc=0; (cd "$root/infrastructure" && "$py" "$root/$script" ${sub:+"$sub"}) || rc=$?
              record "$run" "$rc"; [ "$rc" -eq 0 ] || failed+=("$run") ;;
      esac
    done <<< "$listed"
    if [ "${#failed[@]}" -gt 0 ]; then
      echo "::error::stage $1: ${#failed[@]} gate(s) failed: ${failed[*]}" >&2
      exit 1
    fi
    echo "stage $1: all gates passed"
    ;;
  detection)
    [ "$#" -eq 0 ] || { echo "run-gates: detection takes no arguments" >&2; exit 2; }
    listed=$(python3 -I "$here/_apps.py" --manifest "$manifest" grype) || exit 1
    mapfile -t grype_files <<< "$listed"
    [ "${#grype_files[@]}" -gt 0 ] || { echo "::error::the app manifest lists no scan trees" >&2; exit 1; }
    python3 "$here/detection-gate.py" \
      --kev kev-catalog.json --epss epss-scores.csv.gz \
      --grype "${grype_files[@]}" \
      --dependabot dependabot-alerts.json --previous-vdr previous-vdr-report.json \
      --checkov checkov-results.sarif \
      --inspector inspector-findings.json --access-analyzer access-analyzer-findings.json \
      --security-hub security-hub-findings.json --guardduty guardduty-findings.json \
      --output detection.json
    ;;
  kev)
    # VDR-CSO-AKE: the detection gate's KEV catalog and Grype scans, matched before apply.
    [ "$#" -eq 0 ] || { echo "run-gates: kev takes no arguments" >&2; exit 2; }
    listed=$(python3 -I "$here/_apps.py" --manifest "$manifest" grype) || exit 1
    mapfile -t grype_files <<< "$listed"
    [ "${#grype_files[@]}" -gt 0 ] || { echo "::error::the app manifest lists no scan trees" >&2; exit 1; }
    "${PYTHON:-python3}" "$here/kev-preapply-gate.py" --kev kev-catalog.json --grype "${grype_files[@]}"
    ;;
  findings)
    [ "$#" -eq 0 ] || { echo "run-gates: findings takes no arguments" >&2; exit 2; }
    collect_findings
    ;;
  vdr)
    collect_findings
    build_vdr "$@"
    ;;
  vdr-report)
    build_vdr "$@"
    ;;
  ksi)
    "${PYTHON:-python3}" "$here/../package/validate-ksi-signal.py" ksi-signal.json
    ;;
  vuln)
    "${PYTHON:-python3}" "$here/vuln-gate.py" --vdr vdr-report.json --register "$here/../../data/system/decisions.json"
    ;;
  claims)
    "${PYTHON:-python3}" "$here/../package/_frr.py" --claims --ksi-short ksi-short.json
    ;;
  reconcile)
    commit="${EXPECT_COMMIT:-$(git rev-parse HEAD)}"
    # One gate per layer, in order (scripts/lib/_reconcile.py). The evidence refresh
    # collects no inventory; it passes the verified published signal instead.
    inventory="${RECONCILE_INVENTORY:-$here/../../build/system/inventory-components.json}"
    # A layer named alone runs only its gate, which still needs the hand-off of the
    # layer before it. Each records the same run, so the last result is the overall one.
    case "$#:${1:-}" in
      0:) layers="system package trust" ;;
      1:system|1:package|1:trust) layers="$1" ;;
      *) echo "run-gates: reconcile takes at most one layer (system, package, trust)" >&2; exit 2 ;;
    esac
    for layer in $layers; do
      case "$layer" in
        system) "${PYTHON:-python3}" "$here/reconcile-system.py" --live --inventory "$inventory" ;;
        package) "${PYTHON:-python3}" "$here/../package/reconcile-package.py" --artifacts-dir . \
          --system-handoff "$here/../../build/system/reconcile-system.json" --collected "$inventory" ;;
        trust) "${PYTHON:-python3}" "$here/../trust/reconcile-trust.py" --artifacts-dir . --expect-commit "$commit" \
          --report reconcile-report.json ;;
      esac
    done
    ;;
  redaction)
    if [ "$#" -gt 0 ]; then
      "${PYTHON:-python3}" "$here/../trust/check-published-redaction.py" "$@"
    else
      # Exactly the files the deploy's upload step publishes, from the same governed list.
      files=$("${PYTHON:-python3}" "$here/../trust/published-set.py" scan --by deploy)
      # shellcheck disable=SC2086  # a word list by design
      "${PYTHON:-python3}" "$here/../trust/check-published-redaction.py" $files
    fi
    ;;
  fedrampid)
    if [ "$#" -eq 0 ]; then
      # Every FedRAMP report the deploy publishes, the Trust Center's included.
      reports=$("${PYTHON:-python3}" "$here/../trust/published-set.py" reports --by deploy) || exit 1
      # shellcheck disable=SC2086  # a word list by design
      set -- $reports
    fi
    "${PYTHON:-python3}" "$here/../package/check-fedramp-id.py" "$@"
    ;;
  accessibility)
    [ "$#" -le 1 ] || { echo "run-gates: accessibility takes at most one argument (a site directory)" >&2; exit 2; }
    py="${PYTHON:-python3}"
    tool="$here/../../tools/a11y"
    if ! command -v node > /dev/null 2>&1 || [ ! -d "$tool/node_modules" ]; then
      echo "::error::a11y: the accessibility scanner is unavailable (need node and 'npm ci' in tools/a11y) (fail-closed)" >&2
      exit 1
    fi
    work=$(mktemp -d)
    server=""
    # The local server and work directory go however the gate exits; the result is still recorded.
    trap 'rc=$?; [ -z "$server" ] || kill "$server" 2>/dev/null; rm -rf "$work"; record "scripts/system/run-gates.sh accessibility" $rc' EXIT
    site="$work/site"
    mkdir "$site"
    if [ "$#" -eq 1 ]; then
      cp -R "$1/." "$site/"
    else
      cp -R "$here/../../website/." "$site/"
      rows=$("$py" "$here/../trust/published-set.py" upload --by deploy) || exit 1
      while IFS=$'\t' read -r file key _; do
        mkdir -p "$site/$(dirname "$key")"
        cp "$file" "$site/$key"
      done <<< "$rows"
    fi
    port=$("$py" -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    "$py" -m http.server --bind 127.0.0.1 --directory "$site" "$port" > "$work/server.log" 2>&1 &
    server=$!
    for _ in $(seq 50); do
      "$py" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$port/trust/', timeout=1)" 2>/dev/null && break
      sleep 0.2
    done
    A11Y_CHROME="${A11Y_CHROME:-$(command -v google-chrome || command -v chromium-browser || command -v chromium || true)}"
    export A11Y_CHROME
    # The browser occasionally fails to start: one retry, and a scanner that
    # still cannot run fails the gate as a scanner failure, not a finding.
    ok=0
    for attempt in 1 2; do
      if node "$tool/scan.js" --url "http://127.0.0.1:$port/trust/" --ready-hidden '[data-tc="status"]' \
          --out "$work/scan.json" 2> "$work/scan.stderr" && [ -s "$work/scan.json" ]; then
        ok=1
        break
      fi
      echo "a11y: the scanner failed to run (attempt $attempt of 2):" >&2
      tail -n 20 "$work/scan.stderr" | sed 's/^/     /' >&2
    done
    [ "$ok" = 1 ] || { echo "::error::a11y: the scanner could not run; this is a scanner failure, not a finding (fail-closed)" >&2; exit 1; }
    jq -n --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{runtime: {evaluated_at: $now}}' > "$work/eval-context.json"
    opa eval --strict-builtin-errors -d "$here/../../infrastructure/policy/" -d "$work/eval-context.json" \
      -i "$work/scan.json" "data.terraform.compliance.compliance_report" > "$work/report.json"
    report=$(jq '.result[0].expressions[0].value' "$work/report.json")
    jq -r '.excepted[]? | "a11y: excepted \(.violation.resource) \(.violation.code // .violation.id): \(.exception.justification) (expires \(.exception.expiry))"' <<< "$report"
    if [ "$(jq -r '.compliant' <<< "$report")" != "true" ]; then
      jq -r '.violations[] | "::error::a11y: \(.message)"' <<< "$report" >&2
      exit 1
    fi
    echo "a11y: the rendered Trust Center has no gating accessibility issue"
    ;;
  freshness)
    # The windows, as the package hands them to the trust layer.
    windows=package-registers.json
    "${PYTHON:-python3}" "$here/../package/build-package-manifest.py" --registers-only --output "$windows"
    built=$(sha256sum vdr-report.json | awk '{print $1}')
    "${PYTHON:-python3}" "$here/../trust/check-evidence-freshness.py" --manifest "$windows" \
      --url "${SITE_ORIGIN:-https://samaydlette.com}/.well-known/vdr-report.json" \
      --expect-sha256 "$built" --retries 12 --retry-delay 20
    ;;
  pages)
    "${PYTHON:-python3}" "$here/check-page-hashes.py" --inventory ksi-signal.json \
      --origin "${SITE_ORIGIN:-https://samaydlette.com}"
    ;;
  github)
    "${PYTHON:-python3}" "$here/check-manual-settings.py" --gate
    ;;
  scg)
    "${PYTHON:-python3}" "$here/../package/compare-scg.py" --gate --guide "${1:?guide}" --settings "${2:?settings}"
    ;;
  *)
    echo "run-gates: unknown command $cmd" >&2
    exit 2
    ;;
esac
