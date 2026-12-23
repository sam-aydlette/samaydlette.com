#!/usr/bin/env python3
"""Collects the system's scanner findings into one document (system layer).

Reads what the system's own scanners reported: the OPA gate's results, Checkov, Dependabot, Grype, the normalized
findings a platform adapter writes (infrastructure/schemas/findings.schema.json) and the committed ZAP report. It
collapses results that share a tracking ID and writes {"findings": [...]} for scripts/package/build-vdr-report.py, which
evaluates and reports them (package layer).

The ZAP report's freshness is checked here, where it is read: missing, undated or older than --zap-max-age-days, the
collection stops unless the gate-mode register (infrastructure/schemas/gate-modes.json) records detect-and-recover for
that check, in which case the event is recorded and the run goes on.

A normalized findings document that is given but absent or invalid stops the collection. Every other input that is
absent is an empty finding set; whether each was fetched is the detection gate's job (scripts/system/detection-gate.py).
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import _gates  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = REPO / "build" / "system" / "findings.json"


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
GATE_MODES = REPO / "infrastructure" / "schemas" / "gate-modes.json"


def ingest_opa(path):
    """Load OPA gate output (validations.json from terraform-plan.sh)."""
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        print(f"warning: {path} is not valid JSON", file=sys.stderr)
        return []
    findings = []
    for result in doc.get("results") or []:
        if result.get("compliant"):
            continue
        for v in result.get("violations") or []:
            findings.append({
                "source": "opa",
                "tool_id": result.get("kind", "opa"),
                "tracking_id": f"opa-{result.get('resource_type','x')}-{result.get('resource_name','x')}-{v.get('type','x')}",
                "title": v.get("type", "policy-violation"),
                "description": v.get("message", ""),
                "severity": (v.get("severity") or "MEDIUM").upper(),
                "resource": v.get("resource") or result.get("resource_name") or "",
            })
    return findings


_TF_RESOURCE_LINE = re.compile(r'^resource\s+"([A-Za-z0-9_-]+)"\s+"([A-Za-z0-9_-]+)"')


def _tf_address_from_snippet(text):
    """'type.name' from the first line of a Checkov snippet, if it opens a resource block."""
    for raw in (text or "").splitlines()[:1]:
        m = _TF_RESOURCE_LINE.match(raw.strip())
        if m:
            return f"{m.group(1)}.{m.group(2)}"
    return None


def _tf_stack(path):
    """The root module a scanned file belongs to ("infrastructure/bootstrap"), or
    None for the main stack (infrastructure/) or a path outside it. A Terraform
    address is unique only within its root module."""
    parts = Path(str(path or "")).parts
    if "infrastructure" not in parts:
        return None
    dirs = parts[parts.index("infrastructure"):-1]
    return "/".join(dirs) if len(dirs) > 1 else None


def _scoped(address, path):
    """A finding's identity: the address, qualified by its root module unless it
    is the main stack (whose identities predate this and must not move)."""
    stack = _tf_stack(path)
    return f"{stack}:{address}" if stack else address


def _tf_address_from_file(uri, line):
    """'type.name' of the resource block enclosing `line` in a repo file. Reads
    only files inside the repository; anything else resolves to None."""
    if not uri or not isinstance(line, int) or line < 1:
        return None
    try:
        path = (REPO / uri).resolve()
        path.relative_to(REPO)
        lines = path.read_text().splitlines()
    except (OSError, ValueError):
        return None
    for raw in reversed(lines[:line]):
        m = _TF_RESOURCE_LINE.match(raw)
        if m:
            return f"{m.group(1)}.{m.group(2)}"
    return None


def ingest_checkov(path):
    """Load Checkov findings. Accepts either Checkov's native JSON or SARIF."""
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return []
    findings = []
    # SARIF detection: presence of the runs[] array and a SARIF version field.
    if isinstance(doc, dict) and doc.get("version") and "runs" in doc:
        for run in doc.get("runs") or []:
            for r in run.get("results") or []:
                rule_id = r.get("ruleId") or "checkov"
                level = (r.get("level") or "warning").lower()
                # SARIF "level" → severity. Most Checkov SARIF emits warning;
                # error indicates a higher-severity finding.
                sev = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "MEDIUM")
                msg = (r.get("message") or {}).get("text", rule_id)
                loc, line, snippet = "", None, ""
                locs = r.get("locations") or []
                if locs:
                    phys = locs[0].get("physicalLocation") or {}
                    loc = (phys.get("artifactLocation") or {}).get("uri", "")
                    region = phys.get("region") or {}
                    line = region.get("startLine")
                    snippet = (region.get("snippet") or {}).get("text", "")
                address = _tf_address_from_snippet(snippet) or _tf_address_from_file(loc, line)
                findings.append({
                    "source": "checkov",
                    "tool_id": rule_id,
                    # The Terraform address is the finding's identity; the file is
                    # only where it was seen. Editing the file never resets the clock.
                    "tracking_id": f"checkov-{rule_id}-{_scoped(address, loc) if address else loc}",
                    "legacy_tracking_id": f"checkov-{rule_id}-{loc}",
                    "title": rule_id,
                    "description": msg,
                    "severity": sev,
                    "resource": address or loc,
                    "file": loc,
                    "start_line": line,
                })
        return findings
    # Native Checkov JSON: results.failed_checks[] shape.
    failed = (doc.get("results") or {}).get("failed_checks") or []
    for c in failed:
        findings.append({
            "source": "checkov",
            "tool_id": c.get("check_id", "checkov"),
            "tracking_id": f"checkov-{c.get('check_id','x')}-{_scoped(c.get('resource','x'), c.get('file_path'))}",
            "title": c.get("check_name", "checkov-finding"),
            "description": c.get("description") or c.get("guideline", ""),
            "severity": (c.get("severity") or "MEDIUM").upper(),
            "resource": c.get("resource") or "",
        })
    return findings


def dedupe_findings(findings):
    """Collapse scanner results that share a tracking ID (Checkov reports a
    for_each resource once per instance, all at the same address) into one
    finding with an occurrence count."""
    seen = {}
    for f in findings:
        tid = f.get("tracking_id")
        if tid in seen:
            seen[tid]["occurrences"] = seen[tid].get("occurrences", 1) + 1
        else:
            seen[tid] = f
    return list(seen.values())


def ingest_dependabot(path):
    """Load Dependabot alerts (GitHub API JSON form)."""
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return []
    findings = []
    alerts = doc if isinstance(doc, list) else doc.get("alerts") or []
    for alert in alerts:
        if alert.get("state") in ("dismissed", "fixed"):
            continue
        adv = alert.get("security_advisory") or {}
        sev = (adv.get("severity") or "MEDIUM").upper()
        package = (alert.get("dependency") or {}).get("package") or {}
        # The alert's patched version is the fix state. Absent key -> unknown,
        # which counts as available (vendor dependency lapses).
        sv = alert.get("security_vulnerability")
        if isinstance(sv, dict) and "first_patched_version" in sv:
            patched = (sv.get("first_patched_version") or {}).get("identifier")
            fix_state, fix_versions = ("fixed", [patched]) if patched else ("not-fixed", [])
        else:
            fix_state, fix_versions = "unknown", []
        findings.append({
            "source": "dependabot",
            "tool_id": adv.get("ghsa_id") or adv.get("cve_id") or "dependabot",
            "tracking_id": f"dependabot-{adv.get('ghsa_id') or adv.get('cve_id') or alert.get('number','x')}",
            "title": adv.get("summary", "dependabot-finding"),
            "description": adv.get("description", ""),
            "severity": sev,
            "resource": f"{package.get('ecosystem','npm')}:{package.get('name','')}",
            "cve": adv.get("cve_id"),
            "detected_at": alert.get("created_at"),
            # CVSS impact vector for the CVSS-Environmental PAIN derivation; absent
            # -> assign_pain falls back to the severity proxy.
            "cvss_vector": _extract_cvss_vector(adv.get("cvss")),
            "fix_state": fix_state,
            "fix_versions": fix_versions,
        })
    return findings


def _extract_cvss_vector(cvss):
    """Pull a CVSS v3.x vector string from a scanner's cvss field, which is
    commonly a list of {version, vector, metrics} (Grype) or a single
    {vector_string} object (Dependabot). Prefers a 3.x vector, then any vector."""
    if not cvss:
        return None
    if isinstance(cvss, dict):
        return cvss.get("vector_string") or cvss.get("vector")
    if isinstance(cvss, list):
        vectors = [(str(c.get("version", "")), c.get("vector") or c.get("vector_string"))
                   for c in cvss if isinstance(c, dict)]
        vectors = [(ver, vec) for ver, vec in vectors if vec]
        if not vectors:
            return None
        for ver, vec in vectors:
            if ver.startswith("3"):
                return vec
        return vectors[0][1]
    return None


def ingest_grype(path):
    """Load Grype scan output (`grype ... -o json`).

    Grype is the Software Composition Analysis source for the Silk Reeling app's
    Python (Lambda) and JS (SPA) dependency trees, which Dependabot does not
    watch. Like Dependabot, every match is a CVE/GHSA-bearing component finding,
    so this mirrors ingest_dependabot's shape exactly: severity is carried as an
    uppercased string and, with no CVSS base score, sets the severity band
    through the governed scanner_severity_to_band fallback (as for Dependabot). The
    CVE id is preserved in the `cve` field so build_report's KEV cross-reference
    finds it, and the component identifier prefers the PURL.
    """
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return []
    findings = []
    for m in doc.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        vid = vuln.get("id") or "grype"
        # Grype severities (Critical/High/Medium/Low/Negligible/Unknown) onto the
        # vocabulary the scanner_severity_to_band fallback reads: Negligible ->
        # LOW, Unknown -> MEDIUM. Critical/High pass through unchanged, as
        # Dependabot's do.
        sev = (vuln.get("severity") or "MEDIUM").upper()
        sev = {"NEGLIGIBLE": "LOW", "UNKNOWN": "MEDIUM"}.get(sev, sev)
        name = art.get("name") or ""
        version = art.get("version") or ""
        # Component identifier: PURL when Grype resolved one (e.g.
        # pkg:pypi/numpy@x / pkg:npm/...), else name@version.
        component = art.get("purl") or f"{name}@{version}"
        # KEV matching reads `cve`; only a CVE id can match the CISA catalog, so
        # carry the id there when it is a CVE (GHSA-only matches stay None).
        cve = vid if str(vid).upper().startswith("CVE-") else None
        # CVSS impact vector for the CVSS-Environmental PAIN derivation. Grype
        # carries a cvss[] list on the vulnerability and on relatedVulnerabilities;
        # prefer a v3.x vector. Absent -> assign_pain falls back to the severity proxy.
        cvss_vector = _extract_cvss_vector(vuln.get("cvss"))
        if not cvss_vector:
            for rel in m.get("relatedVulnerabilities") or []:
                cvss_vector = _extract_cvss_vector(rel.get("cvss"))
                if cvss_vector:
                    break
        findings.append({
            "source": "grype",
            "tool_id": vid,
            "tracking_id": f"grype-{vid}-{component}",
            "title": f"{vid} in {name}",
            "description": vuln.get("dataSource", ""),
            "severity": sev,
            "resource": component,
            "cve": cve,
            "cvss_vector": cvss_vector,
            # Fix state decides whether a vendor dependency still holds: it lapses
            # on the first scan where a fix is available, and an unknown state
            # counts as available. Grype: fixed / not-fixed / wont-fix / unknown.
            "fix_state": (vuln.get("fix") or {}).get("state") or "unknown",
            "fix_versions": list((vuln.get("fix") or {}).get("versions") or []),
        })
    return findings


# =============================================================================
# NORMALIZED FINDINGS (--findings): the platform-neutral input
# =============================================================================
# A platform adapter (scripts/system/aws-findings-adapter.py for AWS) turns a cloud
# provider's own findings into this form; the build reads nothing
# platform-specific. The rules are infrastructure/schemas/findings.schema.json,
# checked here without a schema library (the deploy job installs none).
FINDINGS_SCHEMA_VERSION = "findings/v1"
_FINDING_REQUIRED = ("source", "tool_id", "tracking_id", "title", "severity", "resource")
_FINDING_OPTIONAL = {"description", "cve", "detected_at", "cvss_vector", "fix_state", "fix_versions"}
_FINDING_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"}
_FINDING_FIX_STATES = {"fixed", "not-fixed", "unknown"}


def ingest_findings(path):
    """The findings of one normalized findings document. Unlike a scanner's own
    output, it is always written (empty when there is nothing to report), so an
    absent, unreadable or invalid document fails the build: a missing adapter
    run must not read as zero findings."""
    p = Path(path)
    where = f"normalized findings {path}"
    if not p.is_file():
        raise SystemExit(f"::error::{where}: not found (did the platform adapter run?)")
    try:
        doc = json.loads(p.read_text())
    except json.JSONDecodeError as e:
        raise SystemExit(f"::error::{where}: not JSON ({e})") from None
    if not isinstance(doc, dict) or doc.get("schema_version") != FINDINGS_SCHEMA_VERSION:
        raise SystemExit(f"::error::{where}: schema_version is not {FINDINGS_SCHEMA_VERSION}")
    extra = set(doc) - {"schema_version", "platform", "adapter", "findings"}
    if extra or not all(isinstance(doc.get(k), str) and doc[k] for k in ("platform", "adapter")):
        raise SystemExit(f"::error::{where}: needs exactly schema_version, platform, adapter and findings")
    items = doc.get("findings")
    if not isinstance(items, list):
        raise SystemExit(f"::error::{where}: findings is not a list")
    for i, f in enumerate(items):
        bad = None
        if not isinstance(f, dict):
            bad = "not an object"
        elif missing := [k for k in _FINDING_REQUIRED if not isinstance(f.get(k), str) or not f[k]]:
            bad = f"missing {', '.join(missing)}"
        elif unknown := sorted(set(f) - set(_FINDING_REQUIRED) - _FINDING_OPTIONAL):
            bad = f"fields the build does not take from an adapter: {', '.join(unknown)}"
        elif f["severity"] not in _FINDING_SEVERITIES:
            bad = f"severity {f['severity']!r}"
        elif "fix_state" in f and f["fix_state"] not in _FINDING_FIX_STATES:
            bad = f"fix_state {f['fix_state']!r}"
        if bad:
            raise SystemExit(f"::error::{where}: finding {i}: {bad}")
    return [dict(f) for f in items]


ZAP_RISK_TO_SEVERITY = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFORMATIONAL"}


def _zap_generated_iso(doc):
    """The scan's own time from ZAP's '@generated' header, as ISO 8601, or None."""
    stamp = str(doc.get("@generated") or "").strip()
    for fmt in ("%a, %d %b %Y %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(stamp, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return None


ZAP_ALLOWLIST_PATH = REPO / "security" / "zap" / "allowlist.json"


def load_zap_allowlist(path=ZAP_ALLOWLIST_PATH):
    """Governed record of where the outside-in probe was allowlisted (REQ-IRV-11):
    {"entries": [{"url_prefix", "reason", "decided_by", "decided_on"}]}. Fails
    closed on a malformed file or an entry without a decision."""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"::error::ZAP allowlist {path} is unreadable ({type(exc).__name__})") from None
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise SystemExit(f"::error::ZAP allowlist {path} has no entries list")
    for e in entries:
        if not (isinstance(e, dict) and all(isinstance(e.get(k), str) and e.get(k)
                                            for k in ("url_prefix", "reason", "decided_by", "decided_on"))):
            raise SystemExit(f"::error::ZAP allowlist entry {e!r} needs url_prefix, reason, decided_by, decided_on")
    return {"entries": entries}


def _zap_allowlisted(uri, prefix):
    """Scheme and host must be equal (a bare string prefix would let
    https://example.com match https://example.com.evil.net), then path prefix."""
    from urllib.parse import urlsplit
    u, p = urlsplit(uri), urlsplit(prefix)
    return (u.scheme, u.hostname, u.port) == (p.scheme, p.hostname, p.port) and \
        (u.path or "/").startswith(p.path or "/")


def _zap_location(uri, allowlist):
    from urllib.parse import urlsplit
    host = urlsplit(uri).hostname or ""
    listed = any(_zap_allowlisted(uri, e["url_prefix"]) for e in (allowlist or {}).get("entries", []))
    return {"uri": uri, "host": host, "allowlisted": listed}


def ingest_zap(path, allowlist=None):
    """Load an OWASP ZAP JSON report (zaproxy/action-baseline `report_json`, or
    `zap.py ... -J report.json`). DAST source: each alert above informational is
    a web-app vulnerability found against the LIVE site (static pages + API), so
    every one is internet-reachable by definition. ZAP alerts are alert-type
    findings; most carry no CVE, so the alert reference is the tracking id the
    vulnerability gate dispositions against. Returns [] for a missing/garbled
    report — presence/freshness is enforced separately (zap_report_age_days) so a
    skipped scan fails the build rather than silently reading as zero findings."""
    if not path or not Path(path).exists():
        return []
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return []
    findings = []
    generated = _zap_generated_iso(doc)
    for site in doc.get("site") or []:
        target = site.get("@name", "")
        for a in site.get("alerts") or []:
            sev = ZAP_RISK_TO_SEVERITY.get(str(a.get("riskcode", "0")), "MEDIUM")
            if sev == "INFORMATIONAL":
                continue
            ref = a.get("alertRef") or a.get("pluginid") or "zap"
            cveid = str(a.get("cveid") or "")
            # REQ-IRV-11: attribute by the URL observed (host included), and
            # record whether the probe was allowlisted there. A finding is
            # allowlisted only when every location was; one location reached
            # without an allowlist entry is real exposure.
            uris = list(dict.fromkeys(i.get("uri") for i in a.get("instances") or [] if i.get("uri")))
            locations = [_zap_location(u, allowlist) for u in uris]
            findings.append({
                "source": "zap",
                "tool_id": ref,
                "tracking_id": "zap-%s" % ref,
                "title": a.get("alert") or a.get("name") or ref,
                "description": (a.get("desc") or "").strip()[:500],
                "severity": sev,
                "resource": uris[0] if uris else target,
                "locations": locations,
                "allowlisted": bool(locations) and all(loc["allowlisted"] for loc in locations),
                "cve": cveid if cveid.upper().startswith("CVE-") else None,
                "internet_reachable": True,
                "detected_at": generated,
            })
    return findings


def zap_scan(path):
    """When the ZAP report's scan ran and how many alert types it raised, or None without a readable report. The
    findings alone cannot say this: a clean scan leaves none."""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, TypeError, json.JSONDecodeError):
        return None
    return {"generated_at": _zap_generated_iso(doc),
            "alerts": sum(len(s.get("alerts") or []) for s in doc.get("site") or [])}


def zap_report_age_days(path, now):
    """Age (in days) of a ZAP report from its `@generated` header; None if the
    report is missing or carries no parseable timestamp. Used to fail the build
    closed on a stale/absent monthly scan."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        doc = json.loads(p.read_text())
    except json.JSONDecodeError:
        return None
    stamp = doc.get("@generated")
    if not stamp:
        return None
    for fmt in ("%a, %d %b %Y %H:%M:%S", "%a, %d %b %Y %H:%M:%S %Z", "%Y-%m-%dT%H:%M:%S"):
        try:
            gen = datetime.strptime(stamp.strip(), fmt)
            return (now.replace(tzinfo=None) - gen).days
        except ValueError:
            continue
    return None


def collect(args, gates):
    """(findings, None) or (None, exit code) when a blocking gate check stops the run."""
    findings = []
    findings.extend(ingest_opa(args.opa))
    findings.extend(ingest_checkov(args.checkov))
    findings.extend(ingest_dependabot(args.dependabot))
    findings.extend(ingest_grype(args.grype))
    for path in args.findings:
        findings.extend(ingest_findings(path))

    # DAST: ingest the committed monthly ZAP report. Bootstrapping is allowed —
    # a MISSING report only warns (DAST coverage absent until the first scan is
    # committed), so the pipeline stays green before the operator's first scan.
    # Once a report IS present, it is enforced: an undated or stale one fails the
    # build closed (a skipped/forgotten scan must not read as zero findings).
    if args.zap:
        if not Path(args.zap).exists():
            err = Path(f"{args.zap}.error")
            why = err.read_text(errors="replace").strip()[:200] if err.is_file() else "no file"
            msg = f"No ZAP report at {args.zap} ({why}); DAST coverage is absent (see security/zap/README.md)."
            if _gates.blocks(gates, "detection.zap.missing"):
                print(f"::error::{msg}", file=sys.stderr)
                return None, 1
            _gates.record_event(gates, "detection.zap.missing", msg)
        else:
            findings.extend(ingest_zap(args.zap, load_zap_allowlist()))
            if args.zap_max_age_days > 0:
                age = zap_report_age_days(args.zap, datetime.now(timezone.utc))
                stale = None
                if age is None:
                    stale = f"ZAP report at {args.zap} has no parseable @generated timestamp; regenerate it."
                elif age > args.zap_max_age_days:
                    stale = f"ZAP report is {age} days old (max {args.zap_max_age_days}); run a fresh DAST scan."
                if stale:
                    if _gates.blocks(gates, "detection.zap.stale"):
                        print(f"::error::{stale}", file=sys.stderr)
                        return None, 1
                    _gates.record_event(gates, "detection.zap.stale", stale)
    return dedupe_findings(findings), None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--opa", default="validations.json", help="OPA gate output (default: validations.json in CWD)")
    parser.add_argument("--checkov", default=None, help="Checkov SARIF or JSON output")
    parser.add_argument("--dependabot", default=None, help="Dependabot alerts JSON")
    parser.add_argument("--grype", default=None, help="Grype SCA scan output (grype -o json)")
    parser.add_argument("--zap", default=None, help="OWASP ZAP JSON report (committed monthly DAST scan)")
    parser.add_argument("--zap-max-age-days", type=int, default=14, help="Fail the build if the ZAP report is older than this or missing; default 14 tracks the VDR-TFR-PDD Class C drift-detection cadence (0 disables)")
    parser.add_argument("--findings", action="append", default=[], metavar="FILE", help="A normalized findings document (infrastructure/schemas/findings.schema.json) from a platform adapter, e.g. scripts/system/aws-findings-adapter.py; repeatable. Given but absent or invalid: the build fails.")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="The collected findings document to write (default build/system/findings.json)")
    args = parser.parse_args(argv)
    findings, rc = collect(args, _gates.load_gate_modes(default=GATE_MODES))
    if findings is None:
        return rc
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"findings": findings, "scans": {"zap": zap_scan(args.zap)}}, indent=2) + "\n")
    print(f"{out.name}: {len(findings)} finding(s) collected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
