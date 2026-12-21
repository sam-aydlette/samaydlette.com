#!/usr/bin/env python3
"""The AWS adapter: AWS-native findings to normalized findings.

The finding collector (scripts/system/collect-findings.py) reads AWS findings only in the
normalized form (infrastructure/schemas/findings.schema.json), through
--findings, the same input any other platform's adapter would use. This file is
the only place that knows the shape of an AWS service's findings; everything
downstream (deduplication, scoring, decisions, the gates) is platform-neutral.

  scripts/system/fetch-aws-feeds.sh      fetches the raw feeds (needs AWS credentials)
  scripts/system/aws-findings-adapter.py turns them into one findings document (offline)

A stack on another platform writes its own pair and passes the result to the
VDR build with --findings; it needs nothing in this file.

Feeds:
  --inspector        Amazon Inspector (Lambda standard scanning), as fetched
  --access-analyzer  IAM Access Analyzer (external access), as fetched
  --security-hub     AWS Security Hub CSPM failed controls (NIST SP 800-53 r5), as fetched
  --guardduty        Amazon GuardDuty threat findings, as fetched

Each published field has the AWS account ID masked (scripts/lib/_redact.py). The
`source` of each finding is the name the decision register and the gates know it
by (VULN_SOURCES in build-vdr-report.py and vuln-gate.py).

Usage: aws-findings-adapter.py [--inspector F] [--access-analyzer F] [--security-hub F] [--guardduty F]
                               --output F
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _redact  # noqa: E402

SCHEMA_VERSION = "findings/v1"


def _cvss_vector(cvss):
    """A CVSS vector from Inspector's cvss list of {version, scoringVector}:
    a 3.x vector first, then any vector (the rule collect-findings.py applies to
    the other scanners)."""
    vectors = [(str(c.get("version") or ""), c.get("scoringVector"))
               for c in cvss or [] if isinstance(c, dict) and c.get("scoringVector")]
    for ver, vec in vectors:
        if ver.startswith("3"):
            return vec
    return vectors[0][1] if vectors else None


def _aws_feed(path, key):
    """The findings list from a wrapped AWS feed (scripts/system/fetch-detection-feeds.sh).
    Absent or unreadable gives [], as for every scanner the VDR build reads:
    whether the feed was present and the service on is the detection gate's job
    (G7), which runs first."""
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return []
    items = doc.get(key) if isinstance(doc, dict) else None
    return items if isinstance(items, list) else []


# Inspector severities onto the vocabulary the VDR's scanner_severity_to_band fallback reads, as Grype's are.
INSPECTOR_SEVERITY = {"INFORMATIONAL": "LOW", "UNTRIAGED": "MEDIUM"}
INSPECTOR_FIX_STATE = {"YES": "fixed", "NO": "not-fixed", "PARTIAL": "fixed"}


def ingest_inspector(path):
    """Amazon Inspector findings for the deployed Lambda functions: a second,
    AWS-run scan of what is deployed, beside Grype's scan of the build. Each
    finding is one CVE in one package of one function; the resource is the
    function's ARN without its version, so it resolves to the inventoried
    function. Suppressed findings are kept: the decision lives in the register."""
    findings = []
    for f in _aws_feed(path, "findings"):
        if f.get("type") != "PACKAGE_VULNERABILITY":
            continue
        det = f.get("packageVulnerabilityDetails") or {}
        vid = det.get("vulnerabilityId") or "inspector"
        res = (f.get("resources") or [{}])[0]
        # Published, so the account ID is masked as the inventory masks it
        # (scripts/lib/_redact.py); resolve_component matches the masked form.
        arn = _redact.redact_text(re.sub(r":(\$LATEST|\d+)$", "", str(res.get("id") or "")))
        function = ((res.get("details") or {}).get("awsLambdaFunction") or {}).get("functionName") \
            or arn.rsplit(":", 1)[-1]
        pkgs = det.get("vulnerablePackages") or [{}]
        pkg = pkgs[0]
        sev = (f.get("severity") or "MEDIUM").upper()
        findings.append({
            "source": "inspector",
            "tool_id": vid,
            "tracking_id": f"inspector-{vid}-{function}-{pkg.get('name', '')}",
            "title": f"{vid} in {pkg.get('name', '')} ({function})",
            "description": det.get("source", ""),
            "severity": INSPECTOR_SEVERITY.get(sev, sev),
            "resource": arn,
            "cve": vid if str(vid).upper().startswith("CVE-") else None,
            "detected_at": f.get("firstObservedAt"),
            "cvss_vector": _cvss_vector(det.get("cvss")),
            "fix_state": INSPECTOR_FIX_STATE.get(f.get("fixAvailable"), "unknown"),
            "fix_versions": [p.get("fixedInVersion") for p in pkgs if p.get("fixedInVersion")],
        })
    return findings


def ingest_access_analyzer(path):
    """IAM Access Analyzer external-access findings: a resource a principal
    outside the account can reach. Public access is HIGH; access granted to a
    named outside principal (a federated identity provider, another account, a
    service) is MEDIUM. Each is decided by a record naming its tracking_id, which
    is stable for one resource, principal and access: a change to any of them is
    a new finding, decided anew. Archived findings are kept: the decision lives
    in the register, never in an archive rule."""
    findings = []
    for f in _aws_feed(path, "findings"):
        if f.get("status") == "RESOLVED":
            continue
        arn = _redact.redact_text(str(f.get("resource") or ""))
        rtype = f.get("resourceType") or "resource"
        name = arn.rsplit("/", 1)[-1] if "/" in arn else arn.rsplit(":", 1)[-1]
        principal = f.get("principal") or {}
        who = ", ".join(f"{k}: {v}" for k, v in sorted(principal.items())) or "unknown principal"
        actions = ", ".join(f.get("action") or []) or "unknown actions"
        public = f.get("isPublic") is True
        findings.append({
            "source": "access-analyzer",
            "tool_id": f"external-access:{rtype}",
            "tracking_id": f"access-analyzer-{f.get('id', 'x')}",
            "title": f"{'Public' if public else 'External'} access to {rtype} {name}",
            "description": _redact.redact_text(
                f"{who} can {actions}"
                + (f" when {json.dumps(f['condition'], sort_keys=True)}" if f.get("condition") else "")
                + f" (status {f.get('status', 'ACTIVE')})."),
            "severity": "HIGH" if public else "MEDIUM",
            "resource": arn,
            "detected_at": f.get("createdAt"),
        })
    return findings


SECURITY_HUB_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}


def ingest_security_hub(path):
    """AWS Security Hub CSPM control findings: one failed control on one
    resource. They are configuration findings, decided as Checkov's are, by a
    record naming the control ID (S3.7, IAM.19) in applies_to.check_ids, so the
    tool_id is the control ID. Only FAILED, ACTIVE findings are carried; a
    suppressed one is kept, since the decision lives in the register."""
    findings = []
    for f in _aws_feed(path, "findings"):
        comp = f.get("Compliance") or {}
        if comp.get("Status") != "FAILED" or f.get("RecordState", "ACTIVE") != "ACTIVE":
            continue
        control = comp.get("SecurityControlId") or str(f.get("GeneratorId") or "security-hub").rsplit("/", 1)[-1]
        res = (f.get("Resources") or [{}])[0]
        rid = _redact.redact_text(str(res.get("Id") or ""))
        name = rid.rsplit("/", 1)[-1] if "/" in rid else rid.rsplit(":", 1)[-1]
        label = str((f.get("Severity") or {}).get("Label") or "").upper()
        label = label if label in SECURITY_HUB_SEVERITIES else "MEDIUM"
        findings.append({
            "source": "security-hub",
            "tool_id": control,
            "tracking_id": f"security-hub-{control}-{name}",
            "title": f"{control}: {f.get('Title') or 'failed control'} ({name})",
            "description": _redact.redact_text(str(f.get("Description") or "")),
            "severity": label,
            "resource": rid,
            "detected_at": f.get("FirstObservedAt"),
        })
    return findings


def _guardduty_severity(score):
    """GuardDuty's numeric severity onto the labels: 9 and up critical, 7 high,
    4 medium, below that low (the bands GuardDuty documents)."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "MEDIUM"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


_SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def _guardduty_resource(f):
    """The resource a GuardDuty finding is about, account ID masked. Root
    credential use is about the account's root user; anything else is named by
    its resource type."""
    res = f.get("Resource") or {}
    key = res.get("AccessKeyDetails") or {}
    if key.get("UserType") == "Root":
        return _redact.redact_text(f"arn:aws:iam::{key.get('PrincipalId') or ''}:root")
    if key.get("UserName"):
        return f"iam-user:{key['UserName']}"
    return str(res.get("ResourceType") or "unknown")


def ingest_guardduty(path):
    """Amazon GuardDuty threat findings, grouped by finding type and the day the
    activity was last seen: one finding per incident, so one sign-in that made
    many root API calls is one finding, decided once. A record decides it by
    naming its tracking_id; the next day's activity is a new finding, decided
    anew. GuardDuty's own description is not published (it names the source IP
    address); the titles name only the API called. Archived findings are kept:
    the decision lives in the register, never in an archive rule."""
    groups = {}
    for f in _aws_feed(path, "findings"):
        ftype = str(f.get("Type") or "unknown")
        svc = f.get("Service") or {}
        last = str(svc.get("EventLastSeen") or f.get("UpdatedAt") or "")
        groups.setdefault((ftype, last[:10]), []).append(f)
    findings = []
    for (ftype, day), members in sorted(groups.items()):
        svc = [m.get("Service") or {} for m in members]
        first = min(str(s.get("EventFirstSeen") or "") for s in svc) or None
        last = max(str(s.get("EventLastSeen") or "") for s in svc) or None
        events = sum(int(s.get("Count") or 0) for s in svc)
        titles = sorted({str(m.get("Title") or "") for m in members} - {""})
        sev = max((_guardduty_severity(m.get("Severity")) for m in members), key=_SEVERITY_ORDER.index)
        slug = re.sub(r"[^A-Za-z0-9.-]+", "-", ftype).strip("-")
        findings.append({
            "source": "guardduty",
            "tool_id": ftype,
            "tracking_id": f"guardduty-{slug}-{day or 'undated'}",
            "title": f"{ftype} on {day or 'an unknown day'}",
            "description": _redact.redact_text(
                f"{events} event(s) in {len(members)} GuardDuty finding(s), {first} to {last}: "
                + " ".join(titles)),
            "severity": sev,
            "resource": _guardduty_resource(members[0]),
            "detected_at": first,
        })
    return findings


def build(inspector=None, access_analyzer=None, security_hub=None, guardduty=None):
    """One normalized findings document from the AWS feeds given."""
    findings = (ingest_inspector(inspector) + ingest_access_analyzer(access_analyzer)
                + ingest_security_hub(security_hub) + ingest_guardduty(guardduty))
    return {"schema_version": SCHEMA_VERSION, "platform": "aws",
            "adapter": "scripts/system/aws-findings-adapter.py", "findings": findings}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--inspector", help="Amazon Inspector status, coverage and findings (scripts/system/fetch-aws-feeds.sh)")
    ap.add_argument("--access-analyzer", help="IAM Access Analyzer analyzer and findings (scripts/system/fetch-aws-feeds.sh)")
    ap.add_argument("--security-hub", help="AWS Security Hub hub, standards and failed findings (scripts/system/fetch-aws-feeds.sh)")
    ap.add_argument("--guardduty", help="Amazon GuardDuty detector and findings (scripts/system/fetch-aws-feeds.sh)")
    ap.add_argument("--output", required=True, help="the normalized findings document to write")
    args = ap.parse_args(argv)
    doc = build(args.inspector, args.access_analyzer, args.security_hub, args.guardduty)
    Path(args.output).write_text(json.dumps(doc, indent=2) + "\n")
    print(f"AWS adapter: {len(doc['findings'])} normalized finding(s) -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
