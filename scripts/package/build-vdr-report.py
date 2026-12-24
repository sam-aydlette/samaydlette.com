#!/usr/bin/env python3
# =============================================================================
# VDR REPORT AGGREGATOR (FedRAMP 20x Vulnerability Detection and Response)
# =============================================================================
# Evaluates the findings scripts/system/collect-findings.py collected from the
# system's scanners (package layer): applies the FedRAMP 20x VDR evaluation
# framework (PAIN N1-N5, IRV, LEV, KEV) and the decision register, and emits a
# single VDR report. The build itself is the report (per VER-RPT-PER and
# VER-TFR-MHR — at least monthly cadence is satisfied by per-deploy emission).
#
# The script blocks the build (exit 1) if any finding exceeds the Class C
# remediation timeframes for its PAIN/IRV/LEV combination per VDR-TFR-PVR.
# The system is FIPS 199 Moderate and follows the FedRAMP 20x Class C timeframes; the class is
# an assurance level, not an impact level.
#
# Inputs (all optional except --collected — missing/empty inputs are handled gracefully):
#   --collected PATH          The collected findings (scripts/system/collect-findings.py,
#                             default build/system/findings.json): OPA, Checkov,
#                             Dependabot, Grype, normalized findings and ZAP.
#   --kev PATH                CISA KEV catalog JSON (cisa.gov format)
#   --checkov-yaml PATH       Path to .checkov.yaml; the skip-check list is
#                             read and each entry becomes a risk-accepted entry
#                             with decision cross-references (VER-RPT-AVI fields
#                             populated).
#   --previous-vdr PATH       Path to the previous VDR report; used as the
#                             first-detected ledger so SLA clocks (Class C
#                             remediation timeframes from VDR-TFR-PVR) carry
#                             across builds. Without this the script treats
#                             every finding as newly-detected.
#   --output PATH             Output VDR report path (default: vdr-report.json)
#
# Exit codes:
#   0 — no findings exceed Class C remediation timeframes
#   1 — at least one finding is past its SLA, or any KEV is unmitigated
#   2 — script error (bad input, etc.)
# =============================================================================

import argparse
from collections import Counter
import hashlib
import json
import os
import re
import sys
import uuid
import urllib.parse
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

# Shared helpers live next to this script; keep it runnable from any cwd.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "system"))
import _decisions  # noqa: E402
from _common import fedramp_id  # noqa: E402
import _gates  # noqa: E402
import _redact  # noqa: E402
import _rules  # noqa: E402
import _triage  # noqa: E402


# =============================================================================
# GOVERNED PAIN CLASSIFIER CONFIG (see infrastructure/schemas/vdr-pain-config.json)
# =============================================================================
# The deterministic CVSS-Environmental PAIN method has exactly two classes of
# tunable knob — the word thresholds and the EPSS likely-exploitable threshold —
# plus the impact/requirement weight tables and the tag-to-requirement maps.
# The memo (s14) requires these to live in GOVERNED CONFIGURATION, not as in-band
# ad-hoc constants, so they are loaded from a versioned, schema-backed JSON file
# and never silently defaulted. The FedRAMP VDR-TFR-PVR remediation-day matrix is
# NOT a knob here either: it is FedRAMP's, read at build time from the pinned
# machine-readable rules (scripts/package/_rules.py), never typed into code.
#
# The config is loaded, validated fail-closed, recorded in the report's
# methodology block, and consumed by assign_pain: the severity band from the CVSS
# base score (or the scanner's severity), the combining table and the scale
# mapping (REQ-PAI-1).
DEFAULT_PAIN_CONFIG = (Path(__file__).resolve().parents[2]
                       / "infrastructure" / "schemas" / "vdr-pain-config.json")


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO_ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PROFILE = REPO_ROOT / "data" / "system-profile.json"
GATE_MODES = REPO_ROOT / "infrastructure" / "schemas" / "gate-modes.json"


def _validate_pain_config(cfg, where):
    """Fail-closed structural validation of the governed impact config. A
    malformed or incomplete config is an error, never a silent fallback to
    built-in defaults: that is what keeps the governed tables from being bypassed."""
    required = ["version", "severity_band_floors", "scanner_severity_to_band", "combining_table",
                "scale_mapping", "epss_threshold", "epss_threshold_rationale",
                "likely_overdue_margin_days", "likely_overdue_margin_rationale"]
    missing = [k for k in required if k not in cfg]
    if missing:
        raise SystemExit(f"::error::PAIN config {where} missing required keys: {missing}")
    floors = cfg["severity_band_floors"]
    if set(floors) != set(BANDS) or any(not isinstance(floors[b], (int, float)) for b in BANDS) \
            or not (floors["Low"] <= floors["Medium"] < floors["High"] < floors["Critical"] <= 10):
        raise SystemExit(f"::error::PAIN config {where}: severity_band_floors must give ascending "
                         f"scores for {list(BANDS)}")
    if any(v not in BANDS for v in cfg["scanner_severity_to_band"].values()):
        raise SystemExit(f"::error::PAIN config {where}: scanner_severity_to_band values must be bands")
    table = cfg["combining_table"]
    if set(table) != set(BANDS) or any(set(table[b]) != set(CRITICALITY_TIERS) or
                                       any(v not in BANDS for v in table[b].values()) for b in BANDS):
        raise SystemExit(f"::error::PAIN config {where}: combining_table must map every band and tier to a band")
    levels = set(_rules.impact_levels())
    scale = cfg["scale_mapping"]
    if set(scale) != set(BANDS) or any(set(scale[b]) != set(AGENCY_SCOPES) or
                                       any(v not in levels for v in scale[b].values()) for b in BANDS):
        raise SystemExit(f"::error::PAIN config {where}: scale_mapping must map every band and agency "
                         f"scope to a level on the rules' scale {sorted(levels)}")
    if not (0 <= cfg["epss_threshold"] <= 1):
        raise SystemExit(f"::error::PAIN config {where}: epss_threshold must be in [0,1]")
    # The threshold is a risk-tolerance decision; it is not published without its reason.
    rationale = cfg["epss_threshold_rationale"]
    if not isinstance(rationale, str) or not rationale.strip():
        raise SystemExit(f"::error::PAIN config {where}: epss_threshold_rationale must be a non-empty string")
    if not isinstance(cfg["likely_overdue_margin_days"], int) or cfg["likely_overdue_margin_days"] < 1:
        raise SystemExit(f"::error::PAIN config {where}: likely_overdue_margin_days must be a positive integer")
    if not str(cfg["likely_overdue_margin_rationale"]).strip():
        raise SystemExit(f"::error::PAIN config {where}: likely_overdue_margin_rationale must be non-empty")


def load_pain_config(path=None):
    """Load + validate the governed PAIN classifier config. Returns
    (config_dict, sha256_hex). Fails closed on a missing/malformed file so the
    governed calibration is always present and auditable (memo s14)."""
    cfg_path = Path(path) if path else DEFAULT_PAIN_CONFIG
    if not cfg_path.exists():
        raise SystemExit(f"::error::PAIN config not found at {cfg_path}; the governed "
                         f"classifier config is required (fail-closed).")
    raw = cfg_path.read_bytes()
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"::error::PAIN config at {cfg_path} is not valid JSON: {exc}") from exc
    _validate_pain_config(cfg, cfg_path)
    return cfg, hashlib.sha256(raw).hexdigest()


# =============================================================================
# CHECKOV CHECK ID → DECISION (data/system/decisions.json)
# =============================================================================
# Every suppressed configuration check resolves to one in-force record in the
# decision register (CR26; it replaced the POA&M): risk-accepted (a real
# weakness, accepted) or false-positive (the scanner is wrong). A suppression
# with no record surfaces with decision_id null, and reconciliation fails on it.
# Loaded once, fail-closed: an unreadable register stops the build.
DECISIONS_PATH = _decisions.DEFAULT_PATH
DECISIONS = _decisions.load(DECISIONS_PATH)
RISK_ACCEPTED_BY_CHECK_ID, FALSE_POSITIVE_BY_CHECK_ID = _decisions.check_maps(DECISIONS)


def use_decisions(path):
    """Rebind the register (main's --decisions)."""
    global DECISIONS_PATH, DECISIONS, RISK_ACCEPTED_BY_CHECK_ID, FALSE_POSITIVE_BY_CHECK_ID
    DECISIONS_PATH = Path(path)
    DECISIONS = _decisions.load(DECISIONS_PATH)
    RISK_ACCEPTED_BY_CHECK_ID, FALSE_POSITIVE_BY_CHECK_ID = _decisions.check_maps(DECISIONS)


def classify_finding(tool_id):
    """Return (disposition, decision_id) for a config-scanner finding.

    disposition is "risk-accepted" or "false-positive" for a documented
    suppression, else (None, None) for a genuinely-open finding that must be
    remediated or given a decision record (the reconciliation gate fails closed
    on any VDR finding left without a decision_id)."""
    cid = tool_id or ""
    if cid in RISK_ACCEPTED_BY_CHECK_ID:
        return ("risk-accepted", RISK_ACCEPTED_BY_CHECK_ID[cid])
    if cid in FALSE_POSITIVE_BY_CHECK_ID:
        return ("false-positive", FALSE_POSITIVE_BY_CHECK_ID[cid])
    return (None, None)


# =============================================================================
# VULNERABILITY DECISIONS (data/system/decisions.json, applies_to.vuln_ids)
# =============================================================================
# A vulnerability from an SCA or DAST scanner (Grype/Dependabot/ZAP) has no
# check ID; it is decided by a record in the decision register that names it in
# applies_to.vuln_ids. The vulnerability gate reads the same register through
# scripts/system/_decisions.py, and resolves a finding's key exactly as
# register_vuln_id() does (cve, else tracking_id, else tool_id), so the two
# gates cannot disagree about which decision a finding resolves to. Whether a
# record is in force, and whether its disposition passes, is the triage
# policy's decision (policies/triage.rego).

# Scanner sources whose findings are vulnerabilities (governed by the register)
# rather than configuration findings (governed by .checkov.yaml + the maps
# above). Mirrors vuln-gate.py's VULN_SOURCES. Access Analyzer findings are
# exposures, and GuardDuty findings threats, not CVEs, but like a DAST alert they
# have no check ID to suppress, so each is decided by a record naming its tracking_id.
VULN_SOURCES = {"grype", "zap", "dependabot", "inspector", "access-analyzer", "guardduty"}

# The disposition vocabulary (REQ-DSP-3), the dispositions that pass the
# vulnerability gate, and those that close a finding for the deadline gate are
# defined in policies/triage.rego (vocabulary), which decides with them:
#   false-positive          the reason it is not exploitable lives inside the
#                           scanned artifact and it never was (REQ-DSP-4)
#   mitigated               a named control, verified by a named check, protects it
#   vendor-dependency       known, exploitable, no fix exists yet; the clock runs
#   under-investigation     not yet known whether it applies; the clock runs
#   operational-requirement Rev5 term for a deliberate acceptance, kept until the
#                           Rev5 term kept for existing records; equivalent to accepted
#   accepted                will not fix; carries the acceptance explanation
#   remediate               a fix is planned; the clock runs


def triage_vocabulary():
    """{"dispositions", "pass", "closing"} from the triage policy."""
    return _triage.vocabulary()


NOT_RECORDED = "not recorded"
_DECISION_FIELDS = ("decided_by", "decided_on", "review_by")


def _decision_fields(entry):
    """REQ-DSP-1: every decision field published; an unrecorded one says so."""
    return {k: (entry or {}).get(k) or NOT_RECORDED for k in _DECISION_FIELDS}


def load_disposition_register(path=None):
    """{vuln_id: entry} from the decision register (default: the one loaded).
    Fails closed on a missing or invalid register (scripts/system/_decisions.py)."""
    reg = _decisions.load(path) if path else DECISIONS
    return _decisions.vuln_register(reg)


def register_vuln_id(finding):
    """The register key for a finding, resolved exactly as vuln-gate.py does."""
    return finding.get("cve") or finding.get("tracking_id") or finding.get("tool_id")


def register_entry(finding, register):
    """(key, entry) from the register for an SCA/DAST finding, or None. Whether
    the entry is in force is the triage policy's decision."""
    if finding.get("source") not in VULN_SOURCES:
        return None
    key = register_vuln_id(finding)
    entry = register.get(key)
    return (key, entry) if entry else None


def classify_vulnerability(finding, register, today=None, mitigation=None):
    """(disposition, decision_id) the triage policy gives an SCA/DAST finding from the
    register, or (None, None). Only a record in force, with a passing disposition
    and a decision reference, confers anything; an entry with no decision_id leaves the
    finding open so invariant (h) fails rather than publish handled-but-untracked."""
    reg = register_entry(finding, register)
    if not reg:
        return (None, None)
    d = _decide_one(finding, register={"key": reg[0], "entry": reg[1]}, mitigation=mitigation,
                    today=today, kind="finding")
    return (d["disposition"], d["decision_id"]) if d["decision_id"] else (None, None)


# =============================================================================
# MITIGATIONS (data/mitigations.json) AND THE LIVE READ (rule 1)
# =============================================================================
# A mitigation names a control by inventory component ID, the control's
# fingerprint when the decision was made, and a verifying check. It is void when
# the control's fingerprint changes (T24), when the check stops passing or has no
# result (T25), when the control leaves the inventory, or past review_by. A void
# mitigation takes its clock reset with it (clock_facts).
#
# effect:
#   full                     fully mitigated: NLEV, lowest impact level. Rule 1:
#                            only when the verifying check reads live state, i.e.
#                            the signed runtime signal, verified and fresh.
#   not-reachable            the finding is NIRV
#   not-likely-exploitable   the finding is NLEV (never for a KEV)
MITIGATIONS_PATH = Path(__file__).resolve().parents[2] / "data" / "mitigations.json"
RUNTIME_PUBKEY_PATH = (Path(__file__).resolve().parents[2] / "infrastructure" / "keys"
                       / "runtime-signing-key.json")
MITIGATION_EFFECTS = {"full", "not-reachable", "not-likely-exploitable"}
VERIFYING_SIGNALS = {"runtime", "deploy"}
# The runtime emitter runs daily; two days allows one missed run. Moves to the
# governed freshness config with the other windows.
RUNTIME_SIGNAL_MAX_AGE_HOURS = 48


def component_fingerprint(component):
    """sha256 over the component's canonical JSON. Any change to the control's
    declared configuration changes it and voids the mitigations that name it."""
    canon = json.dumps(component, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def load_mitigations(path=None):
    """{id: record} from the governed mitigations file. Missing file: none. A
    malformed record fails the build: a mitigation that silently fails to load
    would put a finding back on an expired clock without saying why, and one
    that loads half-formed could clear a finding it should not."""
    p = Path(path) if path else MITIGATIONS_PATH
    if not p.exists():
        return {}
    try:
        doc = json.loads(p.read_text())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"::error::mitigations at {p} are not valid JSON: {exc}") from exc
    out = {}
    for mid, m in (doc.get("mitigations") or {}).items():
        where = f"mitigation {mid} in {p}"
        if not isinstance(m, dict):
            raise SystemExit(f"::error::{where} is not an object")
        ctl, vc = m.get("control") or {}, m.get("verifying_check") or {}
        missing = [k for k in ("finding", "justification", "decided_by", "decided_on", "review_by")
                   if not m.get(k)]
        missing += [f"control.{k}" for k in ("component_id", "fingerprint") if not ctl.get(k)]
        missing += [f"verifying_check.{k}" for k in ("signal", "policy") if not vc.get(k)]
        if missing:
            raise SystemExit(f"::error::{where} is missing {', '.join(missing)}")
        if m.get("effect") not in MITIGATION_EFFECTS:
            raise SystemExit(f"::error::{where} effect {m.get('effect')!r} is not one of {sorted(MITIGATION_EFFECTS)}")
        if vc["signal"] not in VERIFYING_SIGNALS:
            raise SystemExit(f"::error::{where} verifying_check.signal {vc['signal']!r} is not one of {sorted(VERIFYING_SIGNALS)}")
        for k in ("decided_on", "review_by"):
            try:
                date.fromisoformat(str(m[k]))
            except ValueError as exc:
                raise SystemExit(f"::error::{where} {k} {m[k]!r} is not a date") from exc
        out[mid] = m
    return out


def load_runtime_signal(path, pubkey_path=None, now=None, max_age_hours=RUNTIME_SIGNAL_MAX_AGE_HOURS):
    """The signed runtime signal: the only live read a mitigation can cite.

    Verified against the committed P-256 key (infrastructure/keys/
    runtime-signing-key.json) with the signer's canonical form
    (sorted keys, compact, provenance.attestation removed). Anything short of a
    verified, fresh signal yields no validations a full mitigation can use."""
    now = now or datetime.now(timezone.utc)
    out = {"verified": False, "fresh": False, "reason": None, "validations": [], "emitted_at": None}
    p = Path(path) if path else None
    if not p or not p.exists():
        out["reason"] = "no runtime signal supplied"
        return out
    try:
        sig = json.loads(p.read_text())
    except json.JSONDecodeError:
        out["reason"] = "runtime signal is not valid JSON"
        return out
    try:
        import base64
        import copy
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        out["reason"] = "cryptography is not installed; the runtime signal cannot be verified"
        return out
    try:
        key_doc = json.loads(Path(pubkey_path or RUNTIME_PUBKEY_PATH).read_text())
        pem = key_doc["public_key_pem"].encode("ascii")
        if hashlib.sha256(pem).hexdigest() != key_doc.get("public_key_sha256"):
            raise ValueError("pinned key does not match its recorded sha256")
        key = serialization.load_pem_public_key(pem)
        raw = base64.b64decode(sig["provenance"]["attestation"]["signature"])
        body = copy.deepcopy(sig)
        body["provenance"].pop("attestation", None)
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        key.verify(raw, canon, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, KeyError, TypeError, ValueError, OSError, AttributeError) as exc:
        out["reason"] = f"runtime signal signature does not verify ({type(exc).__name__})"
        return out
    out["verified"] = True
    out["emitted_at"] = sig.get("emitted_at")
    emitted = _ts(sig.get("emitted_at"), None) if sig.get("emitted_at") else None
    out["fresh"] = bool(emitted and timedelta(0) <= now - emitted <= timedelta(hours=max_age_hours))
    if not out["fresh"]:
        out["reason"] = f"runtime signal emitted {sig.get('emitted_at')} is outside {max_age_hours}h"
    out["validations"] = sig.get("validations") or []
    return out


def mitigation_state(finding, mitigations, inventory, runtime, today):
    """The mitigation covering this finding, evaluated, or None. When several
    name the finding, the first valid one (by ID) is used, else the first; a
    void record never hides a valid one. `matched` lists every ID that named it."""
    keys = {register_vuln_id(finding), finding.get("tracking_id"),
            finding.get("tool_id") or ""}
    states = [_mitigation_state_one(mid, m, inventory, runtime, today)
              for mid, m in sorted(mitigations.items()) if m["finding"] in keys]
    if not states:
        return None
    chosen = next((st for st in states if st["valid"]), states[0])
    return {**chosen, "matched": [st["id"] for st in states]}


def _mitigation_state_one(mid, m, inventory, runtime, today):
    ctl, vc = m["control"], m["verifying_check"]
    cid = ctl["component_id"]
    out = {"id": mid, "effect": m["effect"], "valid": False, "void_reason": None,
           "control": {"component_id": cid, "setting": ctl.get("setting")},
           "verifying_check": {"signal": vc["signal"], "policy": vc["policy"]},
           "justification": m["justification"],
           "verified_on": f"{m['decided_on']}T00:00:00+00:00",
           **_decision_fields(m)}

    def void(reason):
        out["void_reason"] = reason
        return out

    if date.fromisoformat(str(m["review_by"])) < today:
        return void(f"review_by {m['review_by']} has passed")
    comp = (inventory.get("components") or {}).get(cid)
    if comp is None:
        return void(f"control {cid} is not in the inventory")
    if component_fingerprint(comp) != ctl["fingerprint"]:
        return void(f"control {cid} changed since the decision (fingerprint differs)")
    if m["effect"] == "full" and vc["signal"] != "runtime":
        return void("a full mitigation needs a verifying check that reads live state")
    if vc["signal"] == "runtime":
        rt = runtime or {}
        if not rt.get("verified"):
            return void(f"no live read: {rt.get('reason') or 'runtime signal not verified'}")
        if not rt.get("fresh"):
            return void(f"no live read: {rt.get('reason') or 'runtime signal stale'}")
        results = rt.get("validations") or []
    else:
        results = inventory.get("validations") or []
    hits = [v for v in results
            if (v.get("policy") or {}).get("id") == vc["policy"] and cid in (v.get("component_refs") or [])]
    if not hits:
        return void(f"verifying check {vc['policy']} has no result for {cid}")
    if any(v.get("result") != "pass" for v in hits):
        return void(f"verifying check {vc['policy']} does not pass for {cid}")
    out["valid"] = True
    return out

# Per-suppression PAIN fallbacks.
# Only the PAIN fallback is kept here, for a suppression whose check has no
# governed vector in force. IRV comes from the inventory (a central suppression
# names no resource, so it is unresolved and IRV) and LEV from Figure 7.
SUPPRESSION_EVALUATION = {
    "CKV_AWS_68":  {"pain": "N2"},
    "CKV_AWS_117": {"pain": "N1"},
    "CKV_AWS_35":  {"pain": "N1"},
    "CKV2_AWS_10": {"pain": "N1"},
    "CKV_AWS_252": {"pain": "N1"},
}

# Rationale per suppressed check, mirrored from .checkov.yaml comments and the
# corresponding decision records. Used to populate VER-RPT-AVI explanation field.
SUPPRESSION_RATIONALE = {
    "CKV_AWS_68":  "Impractical (no-budget, one-person): about $120 a year, and one person would have to tune it and follow up on what it blocks. Nobody has accepted this risk. The site is static, but the Silk Reeling app adds a sign-in and an API. Partial protection without a WAF: AWS Shield Standard covers common network-layer DDoS attacks; API Gateway limits the request rate for the API; Cognito locks out repeated failed sign-ins, only the operator can create accounts, and every sign-in needs a one-time code. Residual: requests are not inspected at the application layer, and the API's request limits do not cover the Cognito sign-in. Real users, or signs of password guessing, reopen this record.",
    "CKV_AWS_117": "The functions run outside a VPC, so they can reach the internet, and nothing restricts or watches that traffic. The Silk Reeling function handles customer data (body landmarks) in memory and does not store it. A VPC protects private endpoints, and there are none. Restricting outbound traffic would take a VPC with endpoints or a NAT gateway, which costs more than a demonstration system with no real users justifies. Residual: compromised function code could send landmarks out. Real users, a private database or stored customer data reopen this record.",
    "CKV_AWS_35":  "CloudTrail log files use SSE-S3, consistent with the DEC-029 decision family: service-written control-plane records about this account's own infrastructure; a CMK adds key sprawl and a decrypt dependency for every consumer without a confidentiality benefit.",
    "CKV2_AWS_10": "CloudWatch Logs integration declined: it duplicates every management event into paid log-group storage to enable metric filters this single-operator system reviews quarterly instead (KSI-MLA-RVL). Log-file validation plus the TLS-only versioned bucket carry the integrity requirement.",
    "CKV_AWS_252": "SNS delivery notifications declined: no consumer exists for a per-delivery notification; the quarterly review reads the bucket directly.",
}

# Read .checkov.yaml as YAML if PyYAML is available; fall back to a forgiving
# regex parser that pulls `- CKV_AWS_NNN` entries from the skip-check list.
def _read_checkov_skip_list(yaml_path):
    text = Path(yaml_path).read_text()
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(text) or {}
        return list(doc.get("skip-check", []) or [])
    except ImportError:
        # Stdlib-only fallback. Matches lines under skip-check that look like
        # `  - CKV_AWS_NNN` (optionally with a trailing comment).
        in_skip = False
        ids = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("skip-check:"):
                in_skip = True
                continue
            if in_skip:
                if stripped.startswith("- ") or stripped.startswith("-\t"):
                    val = stripped[1:].strip().split("#", 1)[0].strip()
                    if val:
                        ids.append(val)
                elif stripped and not (stripped.startswith("- ") or stripped.startswith("#")):
                    in_skip = False
        return ids


# =============================================================================
# Class C remediation timeframes from VDR-TFR-PVR (FedRAMP CR26)
# =============================================================================
# Days from evaluation, keyed (pain_n, lev, irv). Read from FedRAMP's pinned
# machine-readable rules (infrastructure/schemas/fedramp-rules/), not typed in
# (REQ-RUL-1). N1 has no timeframe (mitigate during routine operations). A
# missing or altered rules file fails the build.


def rules_pin():
    """The FedRAMP rules version this report used (REQ-RUL-2)."""
    return _rules.pin()


# Treats this system's components as not internet-reachable by default. The
# internet-facing surfaces are (1) CloudFront serving static content and (2) the
# public Silk Reeling API Gateway HTTP API fronting its app Lambda. The internal
# compliance Lambda is NOT internet-reachable (only invokable via EventBridge).
# Findings tied to CloudFront / S3 / static content or the Silk Reeling public
# app are upgraded to IRV true; Grype SCA findings additionally carry an explicit
# internet_reachable=True (see ingest_grype) since they ride that public Lambda.


# =============================================================================
# INGESTION
# =============================================================================


def false_positive_checks():
    """Check IDs suppressed as false positives: the in-force false-positive
    records of the decision register. A suppressed check listed there is the
    scanner being wrong, not an accepted risk, and is reported separately."""
    return set(FALSE_POSITIVE_BY_CHECK_ID)


def load_decision_records(path=None):
    """{DEC id: {decided_by, decided_on, review_by}} for each in-force record."""
    return _decisions.decision_fields(_decisions.load(path) if path else DECISIONS)


def _decision_detection_dates():
    """{DEC id: original detection date}, the source's own detection time for a
    suppression (REQ-SRC-1)."""
    return _decisions.detection_dates(DECISIONS)


def ingest_suppressions(checkov_yaml):
    """Read .checkov.yaml's skip-check list and emit risk-accepted entries.

    Each entry becomes a risk-accepted record with VER-RPT-AVI fields populated
    (PAIN/IRV/LEV from SUPPRESSION_EVALUATION, explanation from
    SUPPRESSION_RATIONALE, decision cross-reference from RISK_ACCEPTED_BY_CHECK_ID). Checks
    dismissed as false positives are excluded here and reported by
    ingest_false_positives instead.
    """
    suppressions = []
    if not checkov_yaml:
        return suppressions
    p = Path(checkov_yaml)
    if not p.exists():
        return suppressions
    try:
        ids = _read_checkov_skip_list(p)
    except Exception as exc:
        print(f"warning: could not read {p}: {exc}", file=sys.stderr)
        return suppressions
    fp = false_positive_checks()
    detected = _decision_detection_dates()
    for check_id in ids:
        if check_id in fp:
            continue  # false positive — handled by ingest_false_positives
        evaluation = SUPPRESSION_EVALUATION.get(check_id, {"pain": "N1"})
        rationale = SUPPRESSION_RATIONALE.get(check_id, "Suppressed in .checkov.yaml; see the corresponding decision record for rationale.")
        suppressions.append({
            "tracking_id": check_id,
            "decision_id": RISK_ACCEPTED_BY_CHECK_ID.get(check_id),
            "source": "checkov-suppression",
            "tool_id": check_id,
            "title": f"{check_id} suppressed",
            "description": rationale,
            "resource": ".checkov.yaml",
            "current_disposition": "risk-accepted",
            "detected_at": detected.get(RISK_ACCEPTED_BY_CHECK_ID.get(check_id)),
            "pain": evaluation["pain"],
            "is_kev": False,
            "explanation": rationale,
        })
    return suppressions


def ingest_false_positives(checkov_yaml):
    """Emit the false-positive records: suppressed checks listed in the
    decision register as false positives AND centrally suppressed in
    .checkov.yaml. Disposition is 'false-positive'; each carries its decision_id so
    the finding stays tracked by its decision record (never dropped). Inline
    #checkov:skip= FP checks are not synthesized here — they arrive as real
    scanner findings and are classified in build_report()."""
    fp = false_positive_checks()
    if not checkov_yaml or not fp:
        return []
    p = Path(checkov_yaml)
    if not p.exists():
        return []
    try:
        ids = _read_checkov_skip_list(p)
    except Exception:
        return []
    return [{
        "tracking_id": c,
        "decision_id": FALSE_POSITIVE_BY_CHECK_ID.get(c),
        "source": "checkov-suppression",
        "tool_id": c,
        "title": f"{c} false positive",
        "resource": ".checkov.yaml",
        "current_disposition": "false-positive",
        "explanation": "Investigated; recorded as a false positive in the decision register.",
    } for c in ids if c in fp]


DEFAULT_COLLECTED = Path(__file__).resolve().parents[2] / "build" / "system" / "findings.json"


def load_collected(path):
    """The findings scripts/system/collect-findings.py wrote; fails closed when missing or not a findings document."""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"::error::collected findings at {path} are unreadable ({exc}); "
                         "run scripts/system/collect-findings.py first") from exc
    findings = doc.get("findings") if isinstance(doc, dict) else None
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise SystemExit(f"::error::{path} is not a collected findings document")
    return findings


def ingest_kev(path):
    """Load the CISA KEV catalog: {cve: CISA due date or None} (VDR-TFR-KEV).
    A due date that is not YYYY-MM-DD stops the build."""
    if not path or not Path(path).exists():
        return {}
    try:
        doc = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return {}
    return {v["cveID"]: (_parse_day(v["dueDate"], f"KEV {v['cveID']} dueDate").isoformat()
                         if v.get("dueDate") else None)
            for v in (doc.get("vulnerabilities") or []) if v.get("cveID")}


def kev_due_ns(due_date):
    """The end of CISA's due date (UTC), as the triage policy reads deadlines."""
    if not due_date:
        return None
    end = datetime.combine(date.fromisoformat(due_date), datetime.min.time(), tzinfo=timezone.utc)
    return _triage.to_ns(end + timedelta(days=1))


class EpssScores(dict):
    """{cve: probability} plus the feed's own provenance (REQ-LEV-2): FIRST puts
    the model version and score date on a leading '#' line."""
    model_version = None
    score_date = None


def _epss_header(line, scores):
    for part in line.lstrip("#").split(","):
        key, _, val = part.partition(":")
        if key.strip() == "model_version":
            scores.model_version = val.strip() or None
        elif key.strip() == "score_date":
            scores.score_date = val.strip() or None


def ingest_epss(path):
    """Load EPSS exploit-probabilities -> {cve: probability}. Accepts the FIRST
    EPSS CSV (epss_scores-current.csv, optionally gzipped) or a JSON
    {"data":[{"cve","epss"}]} form. A missing or garbled feed yields an empty map,
    so every finding then falls back to the severity proxy (no silent downgrade)."""
    scores = EpssScores()
    if not path or not Path(path).exists():
        return scores
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":  # gzip magic
        import gzip
        try:
            raw = gzip.decompress(raw)
        except OSError:
            return scores
    text = raw.decode("utf-8", "replace")
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return scores
        scores.model_version = doc.get("model_version")
        scores.score_date = doc.get("score_date")
        for row in doc.get("data") or []:
            cve = row.get("cve")
            try:
                if cve:
                    scores[cve] = float(row.get("epss"))
            except (TypeError, ValueError):
                continue
        return scores
    import csv
    import io
    ci, ei = 0, 1
    header_seen = False
    for row in csv.reader(io.StringIO(text)):
        if not row:
            continue
        if row[0].startswith("#"):
            _epss_header(",".join(row), scores)
            continue
        if not header_seen:
            header_seen = True
            try:
                ci, ei = row.index("cve"), row.index("epss")
            except ValueError:
                ci, ei = 0, 1
            continue
        if len(row) <= max(ci, ei):
            continue
        try:
            scores[row[ci]] = float(row[ei])
        except ValueError:
            continue
    return scores


_LEDGER_KEYS = ("first_detected", "first_evaluated", "clock_start", "clock_basis",
                "historical_pain", "rating_history", "completed_reductions")


def ingest_previous_ledger(path):
    """The previous published VDR is the ledger (REQ-DLN-1). Returns
    {tracking_id: {first_detected, first_evaluated, clock_start, pain,
    historical_pain, rating_history, completed_reductions}} for every finding
    and every risk-accepted record. A record published before first_evaluated
    existed was evaluated in the build that detected it, so first_evaluated
    defaults to first_detected."""
    if not path or not Path(path).exists():
        return {}
    try:
        prev = json.loads(Path(path).read_text())
    except json.JSONDecodeError:
        return {}
    ledger = {}
    for section in ("findings", "risk_accepted"):
        for f in prev.get(section) or []:
            tid, first = f.get("tracking_id"), f.get("first_detected")
            if not tid or not first:
                continue
            e = {k: f[k] for k in _LEDGER_KEYS if f.get(k) is not None}
            e.setdefault("first_evaluated", first)
            if f.get("current_pain") or f.get("pain"):
                e["pain"] = f.get("current_pain") or f.get("pain")
            ledger[tid] = e
    return ledger


def _ts(value, fallback):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return fallback


def clock_facts(f, prior, now):
    """The clock a finding is on (REQ-DLN-1; T34-T36), from the ledger.

    - first_detected: the earliest of the ledger and the source's own time.
    - first_evaluated: carried; set on the first build that evaluated it.
    - clock_start: first_evaluated, moved only by a verified mitigation (T34);
      any other change in evaluation re-selects the timeframe from the same
      start (T35). No disposition pauses it.
    - clock_basis: each start and the mitigation that earned it. A mitigation
      that is no longer in force takes its reset with it, and the finding is
      back on the clock it had before (T24, T25).
    The deadline, likely-overdue and maximum period are decided by the triage
    policy from clock_start and first_evaluated."""
    prior = prior or {}
    candidates = [x for x in (prior.get("first_detected"), f.get("detected_at"), f.get("first_detected")) if x]
    first_detected = min(candidates, key=lambda x: _ts(x, now)) if candidates else now.isoformat()
    first_evaluated = prior.get("first_evaluated") or now.isoformat()
    basis = [dict(b) for b in (prior.get("clock_basis") or []) if isinstance(b, dict) and b.get("start")]
    if not basis:
        basis = [{"start": first_evaluated, "mitigation": None}]
        if prior.get("clock_start") and prior["clock_start"] != first_evaluated:
            # A moved start recorded before its mitigation was: kept only while
            # some verified mitigation still covers the finding.
            basis.append({"start": prior["clock_start"], "mitigation": "unrecorded"})
    active = (f.get("mitigation_id") or "unrecorded") if f.get("verified_mitigation_at") else None
    kept = [b for b in basis
            if b.get("mitigation") is None or b["mitigation"] == active
            or (b["mitigation"] == "unrecorded" and active)]
    voided = [b["mitigation"] for b in basis if b not in kept]
    basis = kept or [{"start": first_evaluated, "mitigation": None}]
    if (active and all(b.get("mitigation") != active for b in basis)
            and _ts(f["verified_mitigation_at"], now) > _ts(basis[-1]["start"], now)):
        basis.append({"start": f["verified_mitigation_at"], "mitigation": active})
    clock_start = basis[-1]["start"]
    start_dt = _ts(clock_start, now)
    first_eval_dt = _ts(first_evaluated, now)
    return {
        "first_detected": first_detected,
        "first_evaluated": first_evaluated,
        "clock_start": clock_start,
        "clock_basis": basis,
        "voided": voided,
        "start_dt": start_dt,
        "first_evaluated_dt": first_eval_dt,
        "days_since_detected": (now - _ts(first_detected, now)).days,
        "days_since_clock_start": (now - start_dt).days,
    }


def evaluation_facts(clk, limit_days):
    """VER-TFR-EVU: days from first detection to first evaluation, and whether
    that exceeded the rule's limit (5 days for Class C, read from the pinned
    rules). A SHOULD, so it is reported per finding, never a gate."""
    elapsed = clk["first_evaluated_dt"] - _ts(clk["first_detected"], clk["first_evaluated_dt"])
    late = elapsed > timedelta(days=limit_days)
    return {
        "evaluation_days": max(elapsed.days, 0),
        "evaluated_late": late,
        "evaluation_explanation": (f"evaluated {elapsed.days}d after first detection; VER-TFR-EVU "
                                   f"expects {limit_days}d" if late else None),
    }


def rating_history(f, prior, now, pain, lev, irv, clk):
    """REQ-PAI-2: the rating history carried from the ledger, appended with the
    time and reason of each change, and the reductions completed."""
    prior = prior or {}
    history = list(prior.get("rating_history") or [])
    reductions = list(prior.get("completed_reductions") or [])
    point = {"at": now.isoformat(), "pain": pain, "lev": lev, "irv": irv}
    if not history:
        history.append({**point, "reason": "first evaluation"})
    else:
        last = history[-1]
        if (last.get("pain"), last.get("lev"), last.get("irv")) != (pain, lev, irv):
            def shown(k, v):
                return "not rated" if k == "pain" and v is None else v
            reason = "re-evaluation: " + "; ".join(
                f"{k} {shown(k, last.get(k))}->{shown(k, v)}" for k, v in (("pain", pain), ("lev", lev), ("irv", irv))
                if last.get(k) != v)
            if f.get("verified_mitigation_at"):
                reason += "; verified mitigation"
            history.append({**point, "reason": reason})
            if last.get("pain") and pain is not None and last["pain"] > pain:
                reductions.append({"at": now.isoformat(), "from": last["pain"], "to": pain, "reason": reason})
    if clk["voided"]:
        history.append({**point, "reason": f"mitigation {', '.join(clk['voided'])} void; "
                                           f"clock returns to {clk['clock_start']}"})
    return {
        "historical_pain": prior.get("historical_pain") or (history[0].get("pain") if history else pain),
        "rating_history": history,
        "completed_reductions": reductions,
    }


# =============================================================================
# EVALUATION (per VDR-EVA-*)
# =============================================================================


_PACKAGE_TYPES = {"npm_package", "pypi_package"}


def load_inventory(ksi_signal_path):
    """Everything resolution needs from the bound inventory: identifier -> component
    index, Terraform components, and each component's type and classification."""
    classes, types, components, validations = {}, {}, {}, []
    p = Path(ksi_signal_path) if ksi_signal_path else None
    if p and p.exists():
        try:
            sig = json.loads(p.read_text())
        except json.JSONDecodeError:
            sig = {}
        for comp in sig.get("components") or []:
            cid = comp.get("component_id")
            if cid:
                classes[cid] = (comp.get("attributes") or {}).get("classification")
                types[cid] = comp.get("type")
                components[cid] = comp
        validations = sig.get("validations") or []
        # REQ-PAI-8: a component is at least as critical as what it can act on.
        for cid, (tier, by) in blast_radius(sig.get("components") or []).items():
            if classes.get(cid):
                classes[cid] = {**classes[cid], "_blast_tier": tier, "_blast_from": by}
    # components and validations: what a mitigation's control and deploy-time
    # verifying check are read from.
    return {"index": build_component_index(ksi_signal_path) if p else {},
            "tf": tf_components_of(ksi_signal_path) if p else [],
            "classes": classes, "types": types,
            "components": components, "validations": validations}


def reach_facts(finding, cid, inventory):
    """What reachability is decided from (REQ-IRV-6): an outside-in observation
    (DAST reached it), the resolved component, whether it is a package, and the
    component's declared internet_reachable. The policy decides IRV."""
    cls = (inventory["classes"].get(cid) or {}) if cid else {}
    declared = cls.get("internet_reachable")
    return {"observed": finding.get("internet_reachable") is True,
            "component_id": cid,
            "is_package": bool(cid) and inventory["types"].get(cid) in _PACKAGE_TYPES,
            "declared": declared if isinstance(declared, bool) else None}


def classification_for(finding, inventory, index):
    """The classification PAIN uses: the resolved component's, or the fail-safe.
    Without an inventory (unit callers), the older index lookup applies."""
    if inventory is None:
        return resolve_classification(finding, index or {})
    cid = resolve_component(finding, inventory["index"], inventory["tf"])
    return (inventory["classes"].get(cid) if cid else None) or _FAILSAFE_CLASSIFICATION


_VEC_METRIC_RE = re.compile(r"/([A-Z]{1,3}):([A-Z])")


def parse_vector(vector):
    """{metric: value} from a CVSS v3.x or v4.0 vector; {} when absent."""
    return dict(_VEC_METRIC_RE.findall("/" + str(vector).split("/", 1)[-1])) if vector else {}


def _impacts(m):
    """(C, I, A) letters from v3 (C/I/A) or v4 (VC/VI/VA) metrics, or None."""
    for keys in (("C", "I", "A"), ("VC", "VI", "VA")):
        if all(k in m for k in keys):
            return tuple(m[k] for k in keys)
    return None


def _no_direct_impact(m):
    imp = _impacts(m)
    return imp is not None and all(x == "N" for x in imp)


EXPLOITATION_SOURCE = "guardduty"
# GuardDuty's Policy class reports account behaviour against best practice (such
# as the operator's own root use), not attack activity, so it is not evidence
# that a vulnerability was exploited (operator, 2026-12-13).
NOT_EXPLOITATION_CLASSES = ("Policy:",)


def assess_exploitation(findings, inventory):
    """VDR-CSO-RES, "assess exploitation of": mark a vulnerability exploitation
    "active" when a GuardDuty threat finding (any class but Policy) names the same inventory
    component. Both resolve through the inventory, so a Terraform address
    (Checkov) and an ARN (GuardDuty, Security Hub) of one resource meet. The policy
    then decides the finding likely exploitable (exploitation-observed). It only
    adds: a finding already marked keeps its mark, and none is cleared. A finding
    whose component does not resolve cannot be assessed and is counted as such.
    Returns (findings, the assessment for the VDR's methodology)."""
    idx, tf = inventory["index"], inventory["tf"]
    threats = {}
    for f in findings:
        if f.get("source") == EXPLOITATION_SOURCE and not str(f.get("tool_id") or "").startswith(NOT_EXPLOITATION_CLASSES):
            cid = resolve_component(f, idx, tf)
            if cid:
                threats.setdefault(cid, []).append(f["tracking_id"])
    out, observed, assessed, unassessed = [], [], 0, 0
    for f in findings:
        if f.get("source") == EXPLOITATION_SOURCE:
            out.append(f)
            continue
        cid = resolve_component(f, idx, tf)
        if cid is None:
            unassessed += 1
        else:
            assessed += 1
            if cid in threats:
                observed.append({"finding": f["tracking_id"], "component_id": cid, "threat_findings": threats[cid]})
                if str(f.get("exploitation") or "").lower() != "active":
                    f = {**f, "exploitation": "active"}
        out.append(f)
    return out, {"source": "Amazon GuardDuty threat findings on the same inventory component",
                 "excluded_classes": list(NOT_EXPLOITATION_CLASSES),
                 "threat_findings": sum(len(v) for v in threats.values()),
                 "assessed": assessed, "unassessed_unresolved_component": unassessed,
                 "observed": observed}


def triage_item(f, kind, *, pain, is_kev, epss_scores, reach, mitigation=None,
                check_decision=None, register=None, clock=None, kev_due=None, setting=None):
    """The facts the triage policy decides one finding from."""
    cve = f.get("cve")
    scores = epss_scores or {}
    return {
        "id": f["tracking_id"],
        "kind": kind,
        "pain": pain,
        "is_kev": bool(is_kev),
        "kev_due_ns": kev_due_ns(kev_due) if is_kev else None,
        "exploitation": f.get("exploitation"),
        "metrics": parse_vector(f.get("cvss_vector")),
        "epss": scores[cve] if cve and cve in scores else None,
        "fully_mitigated": bool(f.get("fully_mitigated")),
        "reach": reach,
        "mitigation": ({"id": mitigation["id"], "valid": bool(mitigation["valid"]),
                        "effect": mitigation["effect"]} if mitigation else None),
        "check_decision": check_decision,
        "register": register,
        "advisory": f.get("cve") or f.get("tool_id"),
        "resource": str(f.get("resource") or ""),
        "fix_state": f.get("fix_state"),
        "clock": clock,
        # VER-EVA-GRV: findings of one CVE are one vulnerability across resources.
        "group": f.get("cve") if kind == "finding" else None,
        "setting": setting,
    }


def _decide_one(finding, *, is_kev=False, irv=False, epss_scores=None, epss_threshold=0.1,
                lev_overrides=None, today=None, kind="suppression", register=None, mitigation=None):
    """The policy's decision for one finding, outside a report (unit callers)."""
    now = datetime.combine(today or datetime.now(timezone.utc).date(), datetime.min.time(),
                           tzinfo=timezone.utc).replace(hour=12)
    reach = {"observed": bool(irv), "component_id": "single-finding", "is_package": False,
             "declared": bool(irv)}
    clock = {"start_ns": _triage.to_ns(now), "first_evaluated_ns": _triage.to_ns(now)}
    item = triage_item({**finding, "tracking_id": "single-finding"}, kind, pain=_rules.impact_levels()[-1],
                       is_kev=is_kev, epss_scores=epss_scores, reach=reach, clock=clock,
                       register=register, mitigation=mitigation)
    return _triage.decide([item], now=now, epss_threshold=epss_threshold, margin_days=0,
                          lev_overrides=lev_overrides)[0]


def lev_determination(finding, epss_scores, epss_threshold, is_kev=False, irv=False):
    """VER-EVA-ELX by the method's Figure 7 (REQ-LEV-1), as decided by the triage
    policy for one finding. Returns (lev, basis).

      1. fully mitigated            -> NLEV
      2. known exploited (KEV)      -> LEV
      3. exploitation observed      -> LEV
      4. FRD-LEV floor: IRV and AV:N/PR:N/UI:N, with some direct impact -> LEV
         (REQ-LEV-3: no prediction score overrides it)
      5. no direct impact (C/I/A all None in a governed vector) -> NLEV
      6. prediction score >= theta  -> LEV, else NLEV
      7. no prediction score        -> LEV until one arrives"""
    d = _decide_one(finding, is_kev=is_kev, irv=irv, epss_scores=epss_scores, epss_threshold=epss_threshold)
    return d["lev"], d["lev_basis"]


def is_likely_exploitable(finding, epss_scores, epss_threshold, is_kev=False, irv=False):
    """Boolean form of lev_determination."""
    return lev_determination(finding, epss_scores, epss_threshold, is_kev=is_kev, irv=irv)[0]


# =============================================================================
# GOVERNED PER-CHECK VECTORS AND LEV OVERRIDES
# =============================================================================
# Config checks (Checkov) carry no CVE and so no published vector. Each
# check ID gets a CVSS vector decided once, by a named person, and reviewed on a
# date; the pipeline applies it to every finding of that check. An entry without
# decided_by/decided_on, or past review_by, is not in force. The vector drives
# both PAIN (CVSS-Environmental) and LEV (floor; no direct impact).
DEFAULT_CHECK_VECTORS = (Path(__file__).resolve().parents[2]
                         / "infrastructure" / "schemas" / "check-vectors.json")
DEFAULT_LEV_OVERRIDES = Path(__file__).resolve().parents[2] / "data" / "lev-overrides.json"
_V3_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_VALUES = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}


def _parse_day(value, where):
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise SystemExit(f"::error::{where}: '{value}' is not a YYYY-MM-DD date (fail-closed)") from None


def _valid_v31(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        return False
    m = parse_vector(vector)
    return all(k in m and m[k] in _V3_VALUES[k] for k in _V3_REQUIRED) and len(m) == len(_V3_REQUIRED)


def load_check_vectors(path=None, today=None):
    """{check_id: entry} for entries in force today. Malformed file or entry fails closed."""
    p = Path(path) if path else DEFAULT_CHECK_VECTORS
    today = today or datetime.now(timezone.utc).date()
    try:
        doc = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"::error::check vectors at {p} unreadable: {exc} (fail-closed)") from exc
    if not isinstance(doc.get("vectors"), dict) or not doc.get("version"):
        raise SystemExit(f"::error::check vectors at {p} need 'version' and a 'vectors' object (fail-closed)")
    in_force = {}
    for check_id, e in doc["vectors"].items():
        where = f"check vectors {p} {check_id}"
        if not isinstance(e, dict) or not _valid_v31(e.get("vector")):
            raise SystemExit(f"::error::{where}: vector must be a complete CVSS:3.1 base vector (fail-closed)")
        if not str(e.get("rationale") or "").strip():
            raise SystemExit(f"::error::{where}: rationale is required (fail-closed)")
        review_by = _parse_day(e.get("review_by"), where)
        if not e.get("decided_by") or not e.get("decided_on"):
            continue  # proposed, not decided: not in force
        _parse_day(e["decided_on"], where)
        if review_by < today:
            continue  # lapsed
        in_force[check_id] = e
    return in_force


def apply_check_vector(finding, vectors):
    """Attach the governed vector to a config finding that has none of its own."""
    if finding.get("cvss_vector") or finding.get("tool_id") not in vectors:
        return finding
    out = dict(finding)
    out["cvss_vector"] = vectors[finding["tool_id"]]["vector"]
    out["vector_source"] = "governed-check-vector"
    return out


# =============================================================================
# CHECK RECORDS: a setting's precondition (method REQ-LEV-10 to REQ-LEV-12)
# =============================================================================
DEFAULT_CHECK_RECORDS = Path(__file__).resolve().parents[2] / "data" / "check-records.json"
PRECONDITIONS = ("network", "credential", "account")
_CHECK_RECORD_FIELDS = ("precondition", "justification", "decided_by", "decided_on", "review_by")


def load_check_records(path=None, today=None):
    """{check_id: record} with `in_force` and `state` added. A record past its
    review_by is kept but not in force. Fails closed on an unreadable file, an
    unknown precondition, a missing field or a bad date."""
    p = Path(path) if path else DEFAULT_CHECK_RECORDS
    today = today or datetime.now(timezone.utc).date()
    try:
        doc = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"::error::check records at {p} unreadable: {exc} (fail-closed)") from exc
    out = {}
    for check_id, r in (doc.get("records") or {}).items():
        for k in _CHECK_RECORD_FIELDS:
            if r.get(k) in (None, ""):
                raise SystemExit(f"::error::check record {check_id} lacks {k} (fail-closed)")
        if r["precondition"] not in PRECONDITIONS:
            raise SystemExit(f"::error::check record {check_id}: precondition {r['precondition']!r} is not one of "
                             f"{', '.join(PRECONDITIONS)} (fail-closed)")
        _parse_day(r["decided_on"], f"check record {check_id}")
        review = _parse_day(r["review_by"], f"check record {check_id}")
        in_force = review >= today
        out[check_id] = {**r, "in_force": in_force,
                         "state": "in force" if in_force else f"review_by {r['review_by']} has passed"}
    return out


def setting_upstream(precondition, cid, inventory):
    """The components a precondition is checked against (REQ-LEV-11), or None when
    they cannot be resolved. credential: the component's holders (held_by);
    account: every identity in the account; network: the component's senders,
    which the inventory does not record, so a network precondition is resolved
    only by the floor (a reachable component) and is otherwise unresolved."""
    if precondition is None or cid is None or inventory is None:
        return None
    comps = inventory.get("components") or {}
    attrs = (comps.get(cid) or {}).get("attributes") or {}
    if precondition == "credential":
        held = attrs.get("held_by")
        return None if not isinstance(held, list) else sorted(set(held) - {cid})
    if precondition == "account":
        account = next((c for c in comps.values() if c.get("type") == "account"), None)
        ids = ((account or {}).get("attributes") or {}).get("identities")
        return None if not isinstance(ids, list) else sorted(set(ids) - {cid})
    return None


def setting_facts(f, cid, inventory, check_records):
    """What the triage policy decides a setting's LEV from. None for a finding
    with an advisory (a CVE), which Figure 7 decides."""
    if check_records is None or f.get("cve"):
        return None
    rec = check_records.get(f.get("tool_id"))
    pre = rec["precondition"] if rec and rec["in_force"] else None
    return {"check_id": f.get("tool_id"),
            "record": ({k: rec[k] for k in ("precondition", "decided_by", "decided_on", "review_by", "in_force",
                                            "state")} if rec else None),
            "precondition": pre, "upstream": setting_upstream(pre, cid, inventory), "upstream_lev": []}


def settle_settings(items, decide):
    """Decide every item, settling the settings' chain (REQ-LEV-11) in at most two
    evaluations of the policy. The first gives every setting all the findings on
    its upstream components as candidates, as if each were likely exploitable;
    only a setting that comes back "precondition-met" depends on the chain.
    Among those, the chain is settled from footholds, where a likely threat actor
    starts: a finding likely exploitable for a reason of its own (the floor,
    observed exploitation, a score at or above the threshold, no record in force,
    unresolved holders). A chained setting is likely exploitable only if its chain
    reaches back to a foothold; findings that meet each other's precondition only
    in a cycle are not (the paper's REQ-LEV-11, revised 2026-12-15). A false
    positive is not a weakness, so it never meets a precondition. The second
    evaluation hands each chained setting the upstream findings that stayed
    likely exploitable. With no settings, one evaluation."""
    settings = [it for it in items if it.get("setting")]
    if not settings:
        return decide(items)
    on = {}
    for it in items:
        cid = (it.get("reach") or {}).get("component_id")
        if cid:
            on.setdefault(cid, []).append(it["id"])

    def upstream_findings(it):
        s = it["setting"]
        return sorted({fid for c in s["upstream"] or () for fid in on.get(c, ()) if fid != it["id"]})

    for it in settings:
        it["setting"]["upstream_lev"] = upstream_findings(it)
    first = decide(items)
    by_id = {it["id"]: d for it, d in zip(items, first, strict=True)}
    chained = {it["id"]: upstream_findings(it) for it in settings
               if by_id[it["id"]]["lev_basis"] == "precondition-met"}

    def counts(fid, lev_chain):
        d = by_id[fid]
        if d.get("disposition") == "false-positive":
            return False
        return fid in lev_chain if fid in chained else bool(d["lev"])

    lev_chain: set = set()
    while True:
        nxt = {fid for fid, ups in chained.items() if any(counts(u, lev_chain) for u in ups)}
        if nxt == lev_chain:
            break
        lev_chain = nxt
    for it in settings:
        if it["id"] in chained:
            it["setting"]["upstream_lev"] = [u for u in chained[it["id"]] if counts(u, lev_chain)]
    return decide(items)


def settings_without_record(items):
    """The coverage gap (T77): checks whose findings have no check record in force."""
    return sorted({it["setting"]["check_id"] for it in items
                   if it.get("setting") and not it["setting"]["precondition"] and it["setting"]["check_id"]})


def setting_block(item, decision):
    """The record and chain a setting publishes (REQ-LEV-12)."""
    s = item.get("setting")
    if not s:
        return None
    met = None
    if decision["lev_basis"] == "precondition-met" and s["upstream_lev"]:
        fid = s["upstream_lev"][0]
        met = {"finding": fid}
    return {"check_id": s["check_id"],
            "record": s["record"] if s["record"] else "not recorded",
            "precondition": s["precondition"],
            "checked": s["upstream"],
            "met_by": met}


def _setting_field(item, decision):
    """{"setting": block} for a setting, {} otherwise (a finding with an advisory,
    or a build run without check records)."""
    block = setting_block(item or {}, decision)
    return {"setting": block} if block else {}


def load_lev_overrides(path=None):
    p = Path(path) if path else DEFAULT_LEV_OVERRIDES
    if not p.exists():
        return {}
    try:
        doc = json.loads(p.read_text())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"::error::LEV overrides at {p} are not valid JSON: {exc} (fail-closed)") from exc
    overrides = doc.get("overrides", {})
    for oid, o in overrides.items():
        for k in ("advisory", "selector", "lev", "justification", "decided_by", "decided_on", "review_by"):
            if o.get(k) in (None, ""):
                raise SystemExit(f"::error::LEV override {oid} lacks {k} (fail-closed)")
        _parse_day(o["review_by"], f"LEV override {oid}")
    return overrides


def apply_lev_override(finding, lev, overrides, today=None, is_kev=False):
    """REQ-LEV-4, as decided by the triage policy for one finding: a decision
    record may override an LEV result for one advisory across components matched
    by a selector, minus named exclusions. It lapses at review_by and never clears
    a known-exploited finding. Returns (lev, override_id or None)."""
    d = _decide_one(finding, is_kev=is_kev, lev_overrides=overrides, today=today, kind="finding")
    return (d["lev"], d["lev_override"]) if d["lev_override"] else (lev, None)


# =============================================================================
# IMPACT (REQ-PAI-1 to REQ-PAI-8)
# =============================================================================
# The rating has three layers: the severity band from the CVSS base score (or the
# scanner's severity, else Critical), a governed combining table that moves the
# band down one step per criticality tier below critical, and a governed mapping
# onto the rules' scale by the number of agencies the component serves. Both
# tables are data (vdr-pain-config.json), published with their sha256.

BANDS = ("Low", "Medium", "High", "Critical")
AGENCY_SCOPES = ("none", "one", "many")

# Conservative fail-safe asset classification for an unresolved asset (memo s7):
# missing metadata must not lower PAIN, so an unknown asset scores loudly.
_FAILSAFE_CLASSIFICATION = {
    "data_sensitivity": "cui", "mission_criticality": "critical",
    "internet_reachable": True, "agency_scope": "multi",
}

# REQ-PAI-3: criticality has four tiers; PII or CUI makes a component critical
# whatever tier it declares, and a missing tier is critical.
CRITICALITY_TIERS = ("low", "moderate", "high", "critical")
SENSITIVE_DATA = frozenset({"pii", "cui"})


def criticality(classification):
    """The tier a rating uses: critical when the component holds PII or CUI or
    declares no tier; otherwise its declared tier."""
    if classification.get("data_sensitivity") in SENSITIVE_DATA:
        return "critical"
    tier = classification.get("mission_criticality")
    return tier if tier in CRITICALITY_TIERS else "critical"


# REQ-PAI-3: agency scope is none, one or many; a missing scope is many. The
# inventory's tag values single and multi are read as one and many (operator,
# 2026-12-15: the tags keep their values, so no infrastructure changes).
_AGENCY_SCOPE = {"none": "none", "one": "one", "single": "one", "many": "many", "multi": "many"}


def agencies(classification):
    """How many agencies the component serves: none, one or many."""
    return _AGENCY_SCOPE.get(classification.get("agency_scope"), "many")

_TIER_RANK = {"low": 0, "moderate": 1, "high": 2, "critical": 3}


def blast_radius(components):
    """REQ-PAI-8: criticality is to the system, so a component is at least as
    critical as every component it can act on (its blast radius). What it can act
    on is read from the inventory's held_by (a component's held_by names who can
    act on it), followed through every step, so a job that can take a role that
    can change a PII pool reaches the pool. Being acted on raises nothing. A
    declared tier can raise a component above this floor, never lower it.
    {component_id: (tier, [components at that tier it can act on])} for each
    component the floor raises above its own tier, the PII/CUI floor included."""
    tiers, acts = {}, {}
    for comp in components:
        cid = comp.get("component_id")
        cls = (comp.get("attributes") or {}).get("classification")
        if cid and cls:
            tiers[cid] = criticality(cls)
    for comp in components:
        cid = comp.get("component_id")
        for holder in (comp.get("attributes") or {}).get("held_by") or []:
            if cid in tiers and holder in tiers and holder != cid:
                acts.setdefault(holder, set()).add(cid)
    out = {}
    for cid, tier in tiers.items():
        reach, stack = set(), [cid]
        while stack:
            for nxt in acts.get(stack.pop(), ()):
                if nxt not in reach and nxt != cid:
                    reach.add(nxt)
                    stack.append(nxt)
        if not reach:
            continue
        top = max((tiers[n] for n in reach), key=lambda x: _TIER_RANK[x])
        if _TIER_RANK[top] > _TIER_RANK[tier]:
            out[cid] = (top, sorted(n for n in reach if tiers[n] == top))
    return out


def _judged(components):
    return {c.get("component_id") for c in components
            if ((c.get("attributes") or {}).get("classification") or {}).get("criticality_judged_by")}


def criticality_queue(ksi_signal_path):
    """REQ-PAI-8: [{component_id, tier, raised_by}] for every component whose
    blast radius raises its tier while no one has judged its criticality."""
    try:
        comps = json.loads(Path(ksi_signal_path).read_text()).get("components") or []
    except (OSError, json.JSONDecodeError):
        return []
    judged = _judged(comps)
    return [{"component_id": cid, "tier": tier, "raised_by": by}
            for cid, (tier, by) in sorted(blast_radius(comps).items()) if cid not in judged]


def build_classification_index(ksi_signal_path):
    """Index the canonical inventory's components by every identifier a finding
    might carry (component_id and its tail, native_id/global_id, tf_name and its
    Terraform-address form, PURL, name) -> the component's classification tags.
    The VDR already binds to one inventory (invariant e); this reads the
    classification that inventory published. Empty dict if the signal is absent."""
    index = {}
    p = Path(ksi_signal_path)
    if not p.exists():
        return index
    try:
        sig = json.loads(p.read_text())
    except json.JSONDecodeError:
        return index
    raised = blast_radius(sig.get("components") or [])
    for comp in sig.get("components") or []:
        cls = (comp.get("attributes") or {}).get("classification")
        if not cls:
            continue
        if comp.get("component_id") in raised:
            tier, by = raised[comp["component_id"]]
            cls = {**cls, "_blast_tier": tier, "_blast_from": by}
        attrs = comp.get("attributes") or {}
        keys = set()
        cid = comp.get("component_id")
        if cid:
            keys.add(cid)
            keys.add(cid.split("::")[-1])
        # native_id is a scalar (ARN/id); global_id is a dict of cross-CSP
        # identifiers ({"purl": ...} / {"sha256": ...}). Index the scalar values,
        # never the dict itself (which is unhashable and would crash the set add).
        for k in ("native_id", "global_id"):
            v = comp.get(k)
            if isinstance(v, str):
                keys.add(v)
            elif isinstance(v, dict):
                keys.update(x for x in v.values() if isinstance(x, str))
        for k in ("tf_name", "name", "purl"):
            if isinstance(attrs.get(k), str):
                keys.add(attrs[k])
        if attrs.get("tf_name") and comp.get("resource_type"):
            keys.add(f"{comp['resource_type']}.{attrs['tf_name']}")
        for key in keys:
            index.setdefault(str(key), cls)
    return index


def build_component_index(ksi_signal_path):
    """The same identifier keys as build_classification_index, mapped to the
    component_id instead of its classification, so each published finding can
    name the inventory component it affects (the trust center's boundary map
    places findings on components). Empty dict if the signal is absent."""
    index = {}
    p = Path(ksi_signal_path)
    if not p.exists():
        return index
    try:
        sig = json.loads(p.read_text())
    except json.JSONDecodeError:
        return index
    for comp in sig.get("components") or []:
        cid = comp.get("component_id")
        if not cid:
            continue
        attrs = comp.get("attributes") or {}
        keys = {cid, cid.split("::")[-1]}
        for k in ("native_id", "global_id"):
            v = comp.get(k)
            if isinstance(v, str):
                keys.add(v)
            elif isinstance(v, dict):
                keys.update(x for x in v.values() if isinstance(x, str))
        for k in ("tf_name", "name", "purl", "tf_address"):
            if isinstance(attrs.get(k), str):
                keys.add(attrs[k])
        if attrs.get("tf_name") and comp.get("resource_type"):
            keys.add(f"{comp['resource_type']}.{attrs['tf_name']}")
        # The other names a component answers to: the account as Security Hub
        # names it, and a distribution's domains. A domain is keyed apart
        # ("host:<name>") so only a URL's host can match it, never another
        # resource by containment.
        for a in attrs.get("aliases") or []:
            if isinstance(a, str):
                keys.add(a if ":" in a else f"host:{a}")
        # The policies a principal carries (an inline policy, an attachment) by
        # their Terraform address, with and without a for_each key, and by the
        # managed policy's ARN.
        for pol in attrs.get("policies") or []:
            addr, arn = pol.get("tf_address"), pol.get("policy_arn")
            if isinstance(addr, str):
                keys.update({addr, addr.split("[", 1)[0]})
            if isinstance(arn, str):
                keys.add(arn)
        for key in keys:
            index.setdefault(str(key), cid)
    return index


_TF_ADDRESS = re.compile(r"^(?:module\.[\w-]+\.)*(aws_[a-z0-9_]+)\.([\w-]+)")


def new_report_id(gen=uuid.uuid4):
    """A random report ID that the publication redaction gate cannot mistake
    for an AWS account ID. About 0.4% of uuid4 values end in twelve decimal
    digits, which the gate (rightly) refuses; draw again instead."""
    while True:
        rid = str(gen())
        if not _redact.find(rid):
            return rid


def resolve_component(finding, index, tf_components=()):
    """The component a finding affects, or None. Stricter than
    resolve_classification, because a map is read as a claim about a specific
    resource: an exact identifier; else a Terraform address, matched by name to
    the one component whose resource type prefixes the finding's (so
    aws_s3_bucket_server_side_encryption_configuration.logs lands on the logs
    bucket); else, for package-style resources only, the longest containment
    match. A file-level finding (".checkov.yaml", "infrastructure/x.tf") is left
    unattributed rather than pinned to whatever component shares a substring."""
    for c in (finding.get("resource"), finding.get("tool_id"), finding.get("cve")):
        if c and str(c) in index:
            return index[str(c)]
        # The inventory publishes ARNs with ACCOUNT in place of the account ID
        # (scripts/lib/_redact.py); a finding that names a full ARN matches it so.
        if c and _redact.redact_text(str(c)) in index:
            return index[_redact.redact_text(str(c))]
    res = _redact.redact_text(str(finding.get("resource") or ""))
    m = _TF_ADDRESS.match(res)
    if m:
        rtype, rname = m.group(1), m.group(2)
        hits = {cid for cid, tf_type, tf_name in tf_components
                if tf_name == rname and tf_type and rtype.startswith(tf_type)}
        return hits.pop() if len(hits) == 1 else None
    if ":" in res and "/" not in res.split(":", 1)[0]:
        matches = [(key, cid) for key, cid in index.items()
                   if len(key) >= 4 and (key in res or res in key)]
        if matches:
            matches.sort(key=lambda kc: len(kc[0]), reverse=True)
            return matches[0][1]
    # A URL that names no page in the inventory (a DAST finding on the site
    # itself) is placed on whatever serves its host.
    if res.startswith(("https://", "http://")):
        try:
            host = urllib.parse.urlsplit(res).hostname
        except ValueError:  # a malformed URL from a scanner names nothing
            return None
        return index.get(f"host:{host}") if host else None
    return None


def tf_components_of(ksi_signal_path):
    """(component_id, tf_type, tf_name) for every Terraform-backed component."""
    p = Path(ksi_signal_path)
    if not p.exists():
        return []
    try:
        sig = json.loads(p.read_text())
    except json.JSONDecodeError:
        return []
    out = []
    for comp in sig.get("components") or []:
        attrs = comp.get("attributes") or {}
        if attrs.get("tf_name"):
            out.append((comp.get("component_id"), attrs.get("tf_type"), attrs.get("tf_name")))
    return out


def resolve_classification(finding, index):
    """Resolve a finding's affected asset to its classification tags. Tries the
    finding's resource / tool_id / cve as exact index keys first, then a
    containment match for PURL / 'ecosystem:name' SCA resources (e.g. the package
    name 'widget' inside the resource 'pip:widget'). Falls back to the
    conservative fail-safe when nothing resolves (memo s7: unknown scores loudly).

    The containment match is deliberately conservative so it can never quietly
    LOWER a finding's PAIN by latching onto the wrong, lower-criticality asset:
    only specific keys (>= 4 chars) are eligible and the LONGEST (most specific)
    match wins; anything ambiguous or unmatched takes the fail-safe."""
    for c in (finding.get("resource"), finding.get("tool_id"), finding.get("cve")):
        if c and str(c) in index:
            return index[str(c)]
        if c and _redact.redact_text(str(c)) in index:  # see resolve_component
            return index[_redact.redact_text(str(c))]
    res = _redact.redact_text(str(finding.get("resource") or ""))
    if res:
        matches = [(key, cls) for key, cls in index.items()
                   if len(key) >= 4 and (key in res or res in key)]
        if matches:
            matches.sort(key=lambda kc: len(kc[0]), reverse=True)
            return matches[0][1]
    return _FAILSAFE_CLASSIFICATION


# Published in the methodology block: the multi-agency scope is a demonstration
# value (operator, 2026-12-15), never a claim of agency customers.
AGENCY_SCOPE_NOTE = ("SIMULATED: every component is rated as serving many agencies so the demonstration "
                     "exercises the scale's multi-agency levels. No agency uses this offering.")

# CVSS v3.x base metric weights (FIRST CVSS v3.1 specification, section 7.4).
_CVSS3 = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
          "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}
_CVSS3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x):
    """CVSS v3.1 Roundup (specification, Appendix A): the smallest number, to one
    decimal place, equal to or higher than x, free of floating-point error."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def cvss3_base_score(vector):
    """The CVSS v3.x base score of a complete base vector, or None when the vector
    is absent, not v3, or incomplete (REQ-PAI-7 then falls back)."""
    if not vector or not str(vector).startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    m = parse_vector(vector)
    try:
        changed = {"U": False, "C": True}[m["S"]]
        c, i, a = (_CVSS3["CIA"][m[k]] for k in ("C", "I", "A"))
        exploitability = (8.22 * _CVSS3["AV"][m["AV"]] * _CVSS3["AC"][m["AC"]]
                          * _CVSS3_PR[m["S"]][m["PR"]] * _CVSS3["UI"][m["UI"]])
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + exploitability), 10) if changed else min(impact + exploitability, 10))


def severity_band(finding, config):
    """REQ-PAI-7: (band, source, score). The band comes from the CVSS base score;
    with no score, from the scanner's severity through the published fallback;
    with neither, Critical."""
    score = cvss3_base_score(finding.get("cvss_vector"))
    if score is not None:
        floors = config["severity_band_floors"]
        band = next(b for b in reversed(BANDS) if score >= floors[b])
        return band, "cvss-base-score", score
    sev = str(finding.get("severity") or "").upper()
    if sev in config["scanner_severity_to_band"]:
        return config["scanner_severity_to_band"][sev], "scanner-severity", None
    return "Critical", "none", None


def impact_basis(finding, index, config):
    """Every input to the rating, so it can be checked by hand (REQ-PAI-1): the
    band and where it came from, the tier with its basis (as declared, with the
    PII/CUI floor, and the components that raised it, REQ-PAI-8), the number of
    agencies, the initial score and the rating."""
    band, source, score = severity_band(finding, config)
    cls = finding.get("_classification") or resolve_classification(finding, index)
    tier = criticality(cls)
    basis = {"band": band, "band_source": source, "base_score": score}
    tier_basis = {"declared": tier}
    if cls.get("_blast_tier") and _TIER_RANK[cls["_blast_tier"]] > _TIER_RANK[tier]:
        tier = cls["_blast_tier"]
        tier_basis["raised_by"] = list(cls["_blast_from"])
    basis["tier_basis"] = tier_basis
    scope = agencies(cls)
    initial = config["combining_table"][band][tier]
    basis.update({"tier": tier, "agencies": scope, "initial": initial,
                  "rating": config["scale_mapping"][initial][scope]})
    return basis


def assign_pain(finding, index, config):
    """VER-EVA-EPA: the impact rating by the method's three layers (REQ-PAI-1)."""
    return impact_basis(finding, index, config)["rating"]


def technical_impact(finding):
    """REQ-PAI-7: total when the vector's confidentiality and integrity are both
    High, partial otherwise; with no vector, the severity fallback applies
    (partial); with neither, total. An explicit value on the finding wins."""
    if finding.get("technical_impact"):
        return finding["technical_impact"]
    imp = _impacts(parse_vector(finding.get("cvss_vector")))
    if imp is not None:
        return "total" if imp[0] == "H" and imp[1] == "H" else "partial"
    return "partial" if finding.get("severity") else "total"


def class_sla_days(pain, lev, irv):
    """The profile's class remediation timeframe from VDR-TFR-PVR, as the triage
    policy reads it from the pinned rules (data.rules)."""
    return _triage.evaluate("data.vdr.triage.timeframe(input.p, input.l, input.i)",
                            {"cert_class": _rules.cert_class(), "p": pain, "l": bool(lev), "i": bool(irv),
                             "items": []})


# =============================================================================
# BUILD REPORT
# =============================================================================


_AV = {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}
_PR = {"N": "none", "L": "low", "H": "high"}
_CRIT_KEYS = ("data_sensitivity", "mission_criticality", "agency_scope")


def evaluation_factors(report_findings, classifications):
    """VER-EVA-EFA: the eight factors considered for each finding, each with the
    value used and where it came from. Reported with the evaluation; the rating
    itself is decided by VER-EVA (PAIN, IRV, LEV) and does not read them.
    `classifications` maps tracking_id to (classification, is_failsafe)."""
    groups, by_component = {}, {}
    for f in report_findings:
        if f.get("cve"):
            groups.setdefault(f["cve"], []).append(f)
        if f.get("component_id"):
            by_component.setdefault(f["component_id"], []).append(f)
    for f in report_findings:
        m = parse_vector(f.get("cvss_vector"))
        cls, failsafe = classifications.get(f["tracking_id"], (None, True))
        outside = f.get("source") == "zap" or f.get("irv_basis") == "observed"
        members = groups.get(f.get("cve"), [f])
        near = [g for g in by_component.get(f.get("component_id"), []) if g is not f]
        f["evaluation_factors"] = {
            "criticality": {"value": {k: (cls or {}).get(k) for k in _CRIT_KEYS},
                            "source": "fail-safe classification (unresolved asset)" if failsafe
                            else "inventory classification"},
            "reachability": {"value": f.get("internet_reachable"), "source": f.get("irv_basis")},
            "exploitability": {"value": f.get("likely_exploitable"), "source": f.get("lev_basis"),
                               "epss": (f.get("epss") or {}).get("score")},
            "detectability": {"value": "observed from outside" if outside
                              else _AV.get(m.get("AV"), "unknown"),
                              "source": "outside-in scan" if outside
                              else "CVSS attack vector" if m.get("AV") else "no vector"},
            "prevalence": {"value": len({g.get("resource") for g in members}),
                           "source": "resources sharing the CVE" if f.get("cve") else "single finding"},
            "privilege": {"value": {"required": _PR.get(m.get("PR"), "unknown"),
                                    "scope_changed": m.get("S") == "C" if "S" in m else None},
                          "source": "CVSS vector" if m else "no vector"},
            "proximate": {"value": sorted(g["tracking_id"] for g in near),
                          "source": "other findings on the same component, any disposition"
                          if f.get("component_id") else "component unresolved"},
            "known_threats": {"value": bool(f.get("is_kev")) or f.get("lev_basis") == "exploitation-observed",
                              "source": "CISA KEV and observed exploitation"},
        }


def consolidate_by_cve(report_findings, risk_accepted):
    """Consolidate CVE-bearing findings into one ledger entry per CVE.

    The same CVE reported by several scanners (Grype + Dependabot) or affecting
    several components is ONE finding with several assets, not several rows. Each
    entry carries the earliest first_detected, the affected assets (PURL / ARN /
    URL drawn from each finding's resource), the scanners that saw it, the worst
    PAIN, KEV status, and disposition(s). Config findings (no CVE) are not
    consolidated here: they are configuration weaknesses, reported separately.
    """
    groups = {}
    for rec in list(report_findings) + list(risk_accepted):
        cve = rec.get("cve")
        if not cve:
            continue
        g = groups.get(cve)
        if g is None:
            g = groups[cve] = {"cve": cve, "assets": [], "scanners": [],
                               "pain": rec.get("pain"), "first_detected": rec.get("first_detected"),
                               "is_kev": False, "dispositions": set(), "decision_ids": set()}
        asset = rec.get("resource") or ""
        if asset and asset not in g["assets"]:
            g["assets"].append(asset)
        src = rec.get("source")
        if src and src not in g["scanners"]:
            g["scanners"].append(src)
        fd = rec.get("first_detected")
        if fd and (not g["first_detected"] or fd < g["first_detected"]):
            g["first_detected"] = fd
        if rec.get("pain") and (not g["pain"] or rec["pain"] > g["pain"]):
            g["pain"] = rec["pain"]
        g["is_kev"] = g["is_kev"] or bool(rec.get("is_kev"))
        g["dispositions"].add(rec.get("current_disposition", "open"))
        if rec.get("decision_id"):
            g["decision_ids"].add(rec["decision_id"])
    out = []
    for cve, g in sorted(groups.items()):
        g["dispositions"] = sorted(g["dispositions"])
        g["decision_ids"] = sorted(g["decision_ids"])
        out.append(g)
    return out


def load_conformance(path):
    """{profile_version, conformance_sha256, summary} from a conformance-results
    file. Fails closed: GOV-2 requires every output to carry them."""
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"::error::conformance results not found at {path} (REQ-GOV-2)")
    raw = p.read_bytes()
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SystemExit(f"::error::conformance results at {path} are not JSON: {exc}") from exc
    if doc.get("schema") != "conformance-results/1" or not isinstance(doc.get("profile_version"), str):
        raise SystemExit(f"::error::{path} is not a conformance-results/1 document")
    return {"profile_version": doc["profile_version"], "conformance_sha256": hashlib.sha256(raw).hexdigest(),
            "conformance_generated_at": doc.get("generated_at"), "summary": doc.get("summary")}


class BlockingList(list):
    """The blocking tracking IDs, plus the triage block rule behind each one
    (`rules`), so the caller can apply the gate's governed mode per rule."""

    def __init__(self, *a):
        super().__init__(*a)
        self.rules = {}


# The triage block rule each gate check covers (infrastructure/schemas/gate-modes.json).
BLOCK_RULE_CHECK = {"kev": "vdr.kev", "top-impact-lev-irv": "vdr.top-impact-lev-irv",
                    "past-deadline": "vdr.past-deadline"}


def build_report(findings, suppressions, kev_cves, ledger, index=None, config=None,
                 epss_scores=None, disposition_register=None, check_vectors=None,
                 lev_overrides=None, inventory=None, now=None, mitigations=None, runtime=None,
                 decision_records=None, check_records=None):
    # index: inventory classification index (asset CR/IR/AR source). config: the
    # governed PAIN config. epss_scores: {cve: probability} for the LEV union.
    # disposition_register: the operator vulnerability disposition register.
    # All default for callers that don't supply them (e.g. unit tests); the config
    # is loaded fail-closed so scoring is never silently uncalibrated. Without an
    # index, CVE findings resolve to the conservative fail-safe classification
    # (memo s7); without EPSS, LEV falls back to the severity proxy. Without a
    # register, SCA/DAST findings stay open — the fail-closed default.
    if config is None:
        config, _ = load_pain_config()
    if index is None:
        index = {}
    if disposition_register is None:
        disposition_register = {}
    epss_scores = epss_scores or {}
    now = now or datetime.now(timezone.utc)
    today = now.date()
    mitigations = mitigations or {}
    if decision_records is None:
        decision_records = load_decision_records()
    matched_register, matched_mitigations, lapsed = set(), set(), []
    margin_days = int(config["likely_overdue_margin_days"])
    eval_limit = _rules.evaluation_days()
    cls = _rules.cert_class().upper()  # FRC-CSO-FCP: from data/system-profile.json
    report_findings = []
    summary = {
        "by_pain": {"N1": 0, "N2": 0, "N3": 0, "N4": 0, "N5": 0},
        "blocking": 0,
        "kev": 0,
        "risk_accepted_findings": 0,
        "suppressed_checks": len(suppressions),
        "ledger_carried_forward": 0,
        "ledger_newly_detected": 0,
    }
    blocking = BlockingList()

    check_vectors = check_vectors or {}
    lev_overrides = lev_overrides or {}
    inv = inventory or {"index": {}, "tf": [], "classes": {}, "types": {}}
    summary["unresolved_components"] = 0
    # 1. Facts. Everything the triage policy decides from, per finding: the
    #    resolved component and its declared reachability, the PAIN arithmetic,
    #    KEV and EPSS, the verified state of a mitigation, the disposition and
    #    decision records, and the clock from the ledger.
    prepared, items = [], []
    for f in findings:
        f = apply_check_vector(f, check_vectors)
        cid = resolve_component(f, inv["index"], inv["tf"])
        f = {**f, "_classification": classification_for(f, inventory, index)}
        # A mitigation's evidence (fingerprint, live read, signature) is checked
        # here; what a valid one changes is the policy's decision.
        mit = mitigation_state(f, mitigations, inv, runtime, today) if mitigations else None
        if mit:
            matched_mitigations.update(mit.get("matched") or [mit["id"]])
        if mit and mit["valid"]:
            f = {**f, "verified_mitigation_at": mit["verified_on"], "mitigation_id": mit["id"]}
        if cid is None:
            summary["unresolved_components"] += 1
        is_kev = bool(f.get("cve") and f["cve"] in kev_cves)
        kev_due = kev_cves.get(f["cve"]) if is_kev and isinstance(kev_cves, dict) else None

        # Disposition facts. A config finding whose check is a documented
        # suppression (centralized .checkov.yaml or inline #checkov:skip=)
        # carries its decision record; a vulnerability
        # (Grype/Dependabot/ZAP) carries its register entry. Whether either is in
        # force is decided by the policy (REQ-DSP-1, REQ-DSP-2, T16).
        check_disposition, check_ref = classify_finding(f.get("tool_id"))
        check_decision, reg = None, None
        if check_disposition is not None:
            dec = decision_records.get(check_ref) or {}
            check_decision = {"disposition": check_disposition, "decision_id": check_ref,
                              "record": {k: dec[k] for k in _DECISION_FIELDS if k in dec}}
        else:
            reg = register_entry(f, disposition_register)
            if reg:
                matched_register.add(reg[0])

        tid = f["tracking_id"]
        if tid not in ledger and f.get("legacy_tracking_id") in ledger:
            tid = f["legacy_tracking_id"]  # identity changed format; keep the clock
        if tid in ledger:
            summary["ledger_carried_forward"] += 1
        else:
            summary["ledger_newly_detected"] += 1
        clk = clock_facts(f, ledger.get(tid), now)
        basis = impact_basis(f, index, config)
        f["_impact_inputs"] = {k: v for k, v in basis.items() if k != "rating"}
        items.append(triage_item(
            f, "finding", pain=basis["rating"], is_kev=is_kev, epss_scores=epss_scores,
            reach=reach_facts(f, cid, inv), mitigation=mit, check_decision=check_decision, kev_due=kev_due,
            setting=setting_facts(f, cid, inventory, check_records),
            register=({"key": reg[0], "entry": reg[1]} if reg else None),
            clock={"start_ns": _triage.to_ns(clk["start_dt"]),
                   "first_evaluated_ns": _triage.to_ns(clk["first_evaluated_dt"])}))
        prepared.append((f, cid, mit, is_kev, kev_due, check_decision, reg, tid, clk))

    # Risk-accepted entries (.checkov.yaml suppressions) are decided for
    # reachability and exploitability only: they carry no deadline.
    sup_prepared = []
    for s in suppressions:
        s = apply_check_vector(s, check_vectors)
        s_cid = resolve_component(s, inv["index"], inv["tf"])
        s = {**s, "_classification": classification_for(s, inventory, index)}
        s_pain = assign_pain(s, index, config) if s.get("cvss_vector") else s.get("pain")
        items.append(triage_item(s, "suppression", pain=s_pain, is_kev=s.get("is_kev", False),
                                 epss_scores=epss_scores, reach=reach_facts(s, s_cid, inv),
                                 setting=setting_facts(s, s_cid, inventory, check_records)))
        sup_prepared.append((s, s_cid, s_pain))

    # 2. Decisions: one evaluation of policies/triage.rego for the whole report.
    #    A setting's LEV depends on its upstream findings' LEV, so the chain is
    #    settled by iteration (settle_settings); with no settings, once.
    def _decide(batch):
        return _triage.decide(batch, now=now, epss_threshold=config["epss_threshold"],
                              margin_days=margin_days, lev_overrides=lev_overrides)
    decisions = settle_settings(items, _decide)
    without_record = settings_without_record(items)
    if check_records is not None:
        summary["settings_without_check_record"] = without_record
    item_by_id = {it["id"]: it for it in items}

    # 3. Publish.
    classifications = {}
    for (f, cid, mit, is_kev, kev_due, check_decision, reg, tid, clk), d in zip(prepared, decisions[:len(prepared)], strict=True):
        pain, irv, lev, sla = d["pain"], d["irv"], d["lev"], d["sla_days"]
        disposition, finding_decision_id = d["disposition"], d["decision_id"]
        is_suppressed, needs_remediation = d["closed"], d["needs_remediation"]
        fully_mitigated = d["fully_mitigated"]
        f_cls = f.get("_classification") or resolve_classification(f, index)
        classifications[f["tracking_id"]] = (f_cls, f_cls is _FAILSAFE_CLASSIFICATION)
        record = None
        if check_decision is not None:
            record = {"key": check_decision["decision_id"], "disposition": check_decision["disposition"],
                      "decision_id": check_decision["decision_id"], "status": d["record_status"],
                      "reason": d["record_reason"], "source": "decision-record",
                      **_decision_fields(check_decision["record"])}
        elif reg:
            record = {"key": reg[0], "disposition": reg[1].get("disposition"),
                      "decision_id": reg[1].get("decision_id"), "status": d["record_status"],
                      "reason": d["record_reason"], "source": "decisions",
                      **_decision_fields(reg[1])}
        if record and record["status"] == "lapsed":
            lapsed.append(record["key"])
        hist = rating_history(f, ledger.get(tid), now, pain, lev, irv, clk)
        days_since_detected = clk["days_since_clock_start"]
        due_at = _triage.from_ns(d["due_ns"], clk["start_dt"].tzinfo) if d["due_ns"] is not None else None
        accepted_at = (_triage.from_ns(d["accepted_ns"], clk["first_evaluated_dt"].tzinfo)
                       if d["accepted"] else None)
        epss_used = None
        if f.get("cve") and f["cve"] in epss_scores:
            epss_used = {"score": epss_scores[f["cve"]],
                         "model_version": getattr(epss_scores, "model_version", None),
                         "score_date": getattr(epss_scores, "score_date", None)}

        block_this = d["blocking"]
        block_reason = {
            "kev": "KEV (CISA Known Exploited Vulnerability)" + (f"; CISA due date {kev_due}" if kev_due else ""),
            "top-impact-lev-irv": f"{pain}+LEV+IRV (most-severe Class {cls} tier)",
            "past-deadline": (f"past the {f.get('cve')} group deadline ({due_at}), the earliest of its members"
                              if d["group_deadline"] else
                              f"past Class {cls} SLA ({days_since_detected}d > {sla}d from {clk['clock_start']} "
                              f"for PAIN={pain}, LEV={lev}, IRV={irv})"),
        }.get(d["block_rule"]) if block_this else None

        # VER-RPT-VDT per-vulnerability record fields. History and reductions come
        # from the ledger (REQ-PAI-2); the deadline runs whatever the disposition.
        is_overdue = d["is_overdue"]
        next_reduction = ({"estimated_time": due_at, "target_pain": "remediated"}
                          if due_at is not None else None)
        overdue_explanation = (block_reason if block_this
                               else f"within the {f.get('cve')} group deadline ({due_at}), the earliest of its members"
                               if d["group_deadline"]
                               else f"within Class {cls} SLA: {days_since_detected}d of {sla}d allowed"
                               if sla is not None
                               else "informational severity; no remediation SLA applies")
        report_findings.append({
            "tracking_id": f["tracking_id"],
            "source": f["source"],
            "tool_id": f.get("tool_id"),
            "title": f.get("title", ""),
            "description": f.get("description", ""),
            "resource": f.get("resource", ""),
            # Outside-in (ZAP) only: where it was observed and whether the probe
            # was allowlisted there (REQ-IRV-11). Absent for other sources.
            **({"locations": f["locations"], "allowlisted": f.get("allowlisted")}
               if "locations" in f else {}),
            "cve": f.get("cve"),
            "first_detected": clk["first_detected"],
            "first_evaluated": clk["first_evaluated"],
            "clock_start": clk["clock_start"],
            "clock_basis": clk["clock_basis"],
            "days_since_first_detected": clk["days_since_detected"],
            **evaluation_facts(clk, eval_limit),
            "completed_evaluation": now.isoformat(),
            "pain": pain,
            "current_pain": pain,
            "historical_pain": hist["historical_pain"],
            "rating_history": hist["rating_history"],
            "component_id": cid,
            "unresolved_component": cid is None,
            "internet_reachable": irv,
            "irv_basis": d["irv_basis"],
            "likely_exploitable": lev,
            "lev_basis": d["lev_basis"],
            "lev_override": d["lev_override"],
            **_setting_field(item_by_id.get(f["tracking_id"]), d),
            "epss": epss_used,
            "cvss_vector": f.get("cvss_vector"),
            "vector_source": f.get("vector_source") or ("scanner" if f.get("cvss_vector") else None),
            "technical_impact": technical_impact(f),
            # REQ-PAI-1: the inputs behind the rating, so it can be checked by
            # hand. A false positive is not rated, so it has none.
            "impact_inputs": f["_impact_inputs"] if pain is not None else None,
            "is_kev": is_kev,
            "group": f.get("cve"),
            "group_deadline": d["group_deadline"],
            "kev_due_date": kev_due,
            "completed_reductions": hist["completed_reductions"],
            "next_reduction": next_reduction if needs_remediation else None,
            "current_disposition": d["label"] or "open",
            "final_disposition": disposition if is_suppressed else "open",
            "decision_id": finding_decision_id,
            "disposition_record": record,
            "fully_mitigated": fully_mitigated,
            "mitigation": mit,
            "fix_state": f.get("fix_state"),
            "fix_versions": f.get("fix_versions"),
            "remediation_sla_days": sla if needs_remediation else None,
            "remediation_due_at": due_at if d["deadline_applies"] else None,
            "occurrences": f.get("occurrences", 1),
            "is_overdue": is_overdue,
            "will_be_overdue": d["will_be_overdue"],
            "accepted": d["accepted"],
            "accepted_at": accepted_at,
            # VER-RPT-AVI: the recorded justification when an in-force record
            # carries one; otherwise the gap is stated, never filled in.
            "acceptance_explanation": (
                ((reg[1].get("justification") or "").strip() or NOT_RECORDED
                 if reg and d["record_status"] == "in-force" else NOT_RECORDED)
                if d["accepted"] else None),
            "overdue_explanation": (block_reason if block_this
                                    else f"documented suppression ({disposition}); tracked as {finding_decision_id}"
                                    if is_suppressed else overdue_explanation),
            "supplementary_info": "",
            "is_blocking": block_this,
            "block_reason": block_reason,
        })
        # Histogram and blocking counts reflect genuinely-open findings only;
        # suppressed findings are summarized via the risk-accepted/FP counts.
        if not is_suppressed:
            summary["by_pain"][pain] += 1
            if is_kev:
                summary["kev"] += 1
        if block_this:
            summary["blocking"] += 1
            blocking.append(f["tracking_id"])
            blocking.rules[f["tracking_id"]] = d["block_rule"]

    # Register hygiene: records past review_by, and records with no current
    # finding (remediated, withdrawn advisory, or a scan that stopped seeing it).
    summary["lapsed_dispositions"] = sorted(set(lapsed))
    summary["unmatched_dispositions"] = sorted(set(disposition_register) - matched_register)
    summary["unmatched_mitigations"] = sorted(set(mitigations) - matched_mitigations)
    # Each count is named for what it counts, so the JSON reads right on its own:
    # open findings only (not every finding listed), and the two kinds of
    # accepted risk apart: findings dispositioned risk-accepted (e.g. inline
    # CKV2_AWS_56 → DEC-026), and synthesized .checkov.yaml suppressions, which
    # raise no finding and are listed in `risk_accepted`.
    summary["open_findings"] = sum(1 for r in report_findings if r["final_disposition"] == "open")
    summary["dispositioned_findings"] = sum(1 for r in report_findings if r["final_disposition"] != "open")
    summary["risk_accepted_findings"] = sum(1 for r in report_findings if r["final_disposition"] == "risk-accepted")

    # Risk-accepted entries are not subject to the SLA — they carry their
    # rationale (the VER-RPT-AVI explanation field) and a decision cross-reference.
    risk_accepted_records = []
    for (s, s_cid, s_pain), d in zip(sup_prepared, decisions[len(prepared):], strict=True):
        s_clk = clock_facts(s, ledger.get(s["tracking_id"]), now)
        risk_accepted_records.append({
            "tracking_id": s["tracking_id"],
            "decision_id": s.get("decision_id"),
            "source": s["source"],
            "tool_id": s.get("tool_id"),
            "title": s.get("title", ""),
            "resource": s.get("resource", ""),
            "first_detected": s_clk["first_detected"],
            "first_evaluated": s_clk["first_evaluated"],
            **evaluation_facts(s_clk, eval_limit),
            "completed_evaluation": now.isoformat(),
            "pain": s_pain,
            "component_id": s_cid,
            "internet_reachable": d["irv"],
            "irv_basis": d["irv_basis"],
            "likely_exploitable": d["lev"],
            "lev_basis": d["lev_basis"],
            **_setting_field(item_by_id.get(s["tracking_id"]), d),
            "cvss_vector": s.get("cvss_vector"),
            "vector_source": s.get("vector_source"),
            "is_kev": s.get("is_kev", False),
            "current_disposition": s.get("current_disposition", "risk-accepted"),
            "explanation": s.get("explanation", ""),
        })

    evaluation_factors(report_findings, classifications)
    cve_findings = consolidate_by_cve(report_findings, risk_accepted_records)
    summary["unique_cves"] = len(cve_findings)
    summary["unique_cves_open"] = sum(1 for c in cve_findings if "open" in c["dispositions"])

    # Single source of truth for categorization (assessment F-2 / Decision 1).
    _profile = json.loads((Path(__file__).resolve().parents[2] / "data" / "system-profile.json").read_text())
    report = {
        # Major version: 3.0.0 renamed summary fields (#633). Bump it whenever the
        # summary's field set changes; tests/package/test_vdr_trend_ledger.py pins the set per version.
        "report_version": "3.0.0",
        "report_id": new_report_id(),
        "emitted_at": now.isoformat(),
        "system_id": "urn:samaydlette:website-prod",
        "ksi_signal_ref": "/.well-known/ksi-signal.json",
        "decision_register": "data/system/decisions.json",
        "class": cls,
        "impact_level": _profile["impact_level"],
        "summary": summary,
        "findings": report_findings,
        "cve_findings": cve_findings,
        "risk_accepted": risk_accepted_records,
        "rules_reference": {
            "evaluation": "FedRAMP 20x VER-EVA-* (PAIN, IRV, LEV)",
            "timeframes": (f"FedRAMP 20x VDR-TFR-PVR Class {cls} remediation; "
                           f"VDR-TFR-PDD 14-day drift detection; VER-TFR-EVU {eval_limit}-day evaluation; "
                           "VDR-TFR-MVX 3-day machine V&V"),
            "reporting": ("FedRAMP 20x VER-RPT-VDT (per-vulnerability), VER-RPT-AVI (accepted); "
                          "human-readable rendering published per VER-TFR-MHR"),
            "kev": "VDR-TFR-KEV / CISA BOD 26-04",
            "fedramp_rules": rules_pin(),
        },
    }
    return report, blocking


# =============================================================================
# ENTRY
# =============================================================================


def render_markdown(report):
    """Human-readable rendering of the VDR report. CR26 VER-TFR-MHR requires a
    consistent, human-readable report published at least monthly; this is that
    rendering, derived from the signed vdr-report.json (which stays the source
    of truth). Consumers verify the JSON's Sigstore bundle, then read this."""
    s = report.get("summary", {})
    bp = s.get("by_pain", {})
    out = ["# Vulnerability Detection and Response Report", ""]
    out.append(f"- **Class:** {report.get('class')} (impact level {report.get('impact_level')})")
    out.append(f"- **Emitted:** {report.get('emitted_at')}")
    out.append(f"- **Bound to inventory signal:** `{report.get('ksi_signal_id')}`")
    out.append("- **Source of truth:** the signed `vdr-report.json`; this is its "
               "human-readable rendering per VER-TFR-MHR.")
    out += ["", "## Summary", ""]
    fnd = report.get("findings", [])
    # Counted from the findings themselves, so the summary and the table below
    # cannot disagree. (summary.open_findings, once named total_findings, was
    # printed as "Total findings" above a table of every finding.)
    by_disp = Counter(f.get("final_disposition", "") for f in fnd)
    n_open = by_disp.pop("open", 0)
    out.append(f"- Findings: **{len(fnd)}** | Open: **{n_open}** | "
               f"Dispositioned: **{sum(by_disp.values())}**"
               + (" (" + ", ".join(f"{k} {v}" for k, v in sorted(by_disp.items())) + ")" if by_disp else ""))
    # Accepted risks of both kinds: findings dispositioned risk-accepted, and
    # suppressed checks (which raise no finding and are listed in their own
    # section). Say which is which.
    ra_list = report.get("risk_accepted", [])
    n_ra = by_disp.get("risk-accepted", 0)
    out.append(f"- Blocking: **{s.get('blocking', 0)}** | KEV: **{s.get('kev', 0)}** | "
               f"Accepted risks: **{n_ra + len(ra_list)}** "
               f"({n_ra} findings below, {len(ra_list)} suppressed checks)")
    out.append("- Open findings by PAIN: " + ", ".join(f"{k}={bp.get(k, 0)}" for k in ("N1", "N2", "N3", "N4", "N5")))
    out.append(f"- Unique CVEs: {s.get('unique_cves', 0)} ({s.get('unique_cves_open', 0)} open)")
    out += ["", f"## Findings ({len(fnd)}: {n_open} open)", ""]
    if fnd:
        out.append("| Tracking ID | Source | PAIN | IRV | LEV | First detected | Due | Overdue | Disposition |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for f in fnd:
            out.append("| {tid} | {src} | {pain} | {irv} | {lev} | {fd} | {due} | {od} | {disp} |".format(
                tid=f.get("tracking_id", ""), src=f.get("source", ""), pain=f.get("pain") or "not rated",
                irv="Y" if f.get("internet_reachable") else "N",
                lev="Y" if f.get("likely_exploitable") else "N",
                fd=(f.get("first_detected") or "")[:10], due=(f.get("remediation_due_at") or "—")[:10],
                od="YES" if f.get("is_overdue") else "no", disp=f.get("final_disposition", "")))
    else:
        out.append("_No findings._")
    ra = ra_list
    out += ["", f"## Accepted risks with suppressed checks ({len(ra)})", ""]
    if ra:
        out.append("| Tracking ID | PAIN | Decision | Explanation |")
        out.append("|---|---|---|---|")
        for r in ra:
            out.append("| {tid} | {pain} | {dec} | {ex} |".format(
                tid=r.get("tracking_id", ""), pain=r.get("pain", ""), dec=r.get("decision_id") or "—",
                ex=(r.get("explanation", "") or "").replace("|", "\\|")[:160]))
    else:
        out.append("_None._")
    out += ["", "---",
            f"_Rules: VER-EVA-* (evaluation); VDR-TFR-PVR (Class {report.get('class')} remediation timeframes); "
            "VER-RPT-VDT / VER-RPT-AVI (reporting); VDR-TFR-KEV / CISA BOD 26-04 (KEV)._", ""]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--collected", default=str(DEFAULT_COLLECTED), help="The findings scripts/system/collect-findings.py collected from the system's scanners (default build/system/findings.json). Missing or invalid: the build fails.")
    parser.add_argument("--kev", default=None, help="CISA KEV catalog JSON")
    parser.add_argument("--conformance", default=None, help="Signed conformance results (scripts/package/build-conformance.py): the report names their profile version and sha256 (REQ-GOV-2). Given but missing or invalid: the build fails.")
    parser.add_argument("--detection", default=None, help="The detection gate's summary (scripts/system/detection-gate.py --output): recorded in the methodology so the report says what its inputs were and how old.")
    parser.add_argument("--check-vectors", default=None, help="Governed per-check CVSS vectors (default infrastructure/schemas/check-vectors.json).")
    parser.add_argument("--mitigations", default=None, help="Governed mitigation records (default data/mitigations.json).")
    parser.add_argument("--runtime-signal", default=None, help="The signed runtime signal (/.well-known/ksi-signal-runtime.json): the live read a full mitigation needs. Absent, unverified or stale: those mitigations are void.")
    parser.add_argument("--runtime-pubkey", default=None, help="Pinned public key record the runtime signal is verified against (default infrastructure/keys/runtime-signing-key.json).")
    parser.add_argument("--fingerprint", default=None, metavar="COMPONENT_ID", help="Print the fingerprint of one --ksi-signal component (for a new mitigation record) and exit.")
    parser.add_argument("--lev-overrides", default=None, help="LEV override decision records (default data/lev-overrides.json).")
    parser.add_argument("--check-records", default=None, help="Check records: each configuration check's precondition (default data/check-records.json).")
    parser.add_argument("--epss", default=None, help="EPSS scores (FIRST epss_scores-current.csv, optionally gzipped, or JSON). Enables the EPSS likely-exploitable union (EPSS >= threshold OR active); without it, LEV falls back to the severity proxy.")
    parser.add_argument("--checkov-yaml", default=".checkov.yaml", help="Path to .checkov.yaml whose skip-check list defines suppressions (default: .checkov.yaml in CWD)")
    parser.add_argument("--previous-vdr", default=None, help="Path to previous VDR report; preserves first_detected timestamps across builds for SLA-clock enforcement.")
    parser.add_argument("--output", default="vdr-report.json", help="Output report path")
    parser.add_argument("--md-output", default="vdr-report.md", help="Human-readable VDR rendering path (VER-TFR-MHR); empty to skip")
    parser.add_argument("--ksi-signal", default="ksi-signal.json", help="Canonical inventory; its signal_id binds this VDR to one inventory (reconciliation invariant e)")
    parser.add_argument("--pain-config", default=None, help="Governed PAIN classifier config (default: infrastructure/schemas/vdr-pain-config.json). Loaded and validated fail-closed; recorded in the report methodology block.")
    parser.add_argument("--decisions", default=None, help="Decision register (default: data/system/decisions.json). The same file scripts/system/vuln-gate.py and reconciliation read; a decided finding carries its disposition and decision_id into the report. Missing or invalid: the build fails.")
    args = parser.parse_args()
    if args.decisions:
        use_decisions(args.decisions)
    if args.fingerprint:
        comp = load_inventory(args.ksi_signal)["components"].get(args.fingerprint)
        if comp is None:
            raise SystemExit(f"::error::{args.fingerprint} is not a component of {args.ksi_signal}")
        print(component_fingerprint(comp))
        return 0

    # Load the governed classifier calibration. Fails closed if absent/malformed
    # so the knobs are always present and auditable (memo s14). assign_pain
    # consumes them; the methodology block records which version was used.
    pain_config, pain_config_sha256 = load_pain_config(args.pain_config)
    gates = _gates.load_gate_modes(default=GATE_MODES)

    ksi_signal_id = None
    _sig_path = Path(args.ksi_signal)
    if _sig_path.exists():
        ksi_signal_id = json.loads(_sig_path.read_text()).get("signal_id")

    findings = load_collected(args.collected)
    kev_cves = ingest_kev(args.kev)
    epss_scores = ingest_epss(args.epss)
    suppressions = ingest_suppressions(args.checkov_yaml)
    false_positives = ingest_false_positives(args.checkov_yaml)
    ledger = ingest_previous_ledger(args.previous_vdr)

    # Asset-classification index from the bound inventory: the source of each
    # finding's CR/IR/AR in the CVSS-Environmental derivation.
    classification_index = build_classification_index(args.ksi_signal)

    # Decisions for SCA/DAST vulnerabilities — the same register the
    # vulnerability gate reads, so a finding it accepts publishes with the
    # decision_id reconciliation invariant (h) requires.
    disposition_register = load_disposition_register()

    check_vectors = load_check_vectors(args.check_vectors)
    lev_overrides = load_lev_overrides(args.lev_overrides)
    check_records = load_check_records(args.check_records)
    inventory = load_inventory(args.ksi_signal)
    findings, exploitation = assess_exploitation(findings, inventory)
    report, blocking = build_report(findings, suppressions, kev_cves, ledger,
                                    index=classification_index, config=pain_config,
                                    epss_scores=epss_scores,
                                    disposition_register=disposition_register,
                                    check_vectors=check_vectors,
                                    lev_overrides=lev_overrides, check_records=check_records,
                                    inventory=inventory,
                                    mitigations=load_mitigations(args.mitigations),
                                    runtime=load_runtime_signal(args.runtime_signal, args.runtime_pubkey))
    report["fedramp_id"] = fedramp_id(SYSTEM_PROFILE)  # CDS-CSO-FID
    report["ksi_signal_id"] = ksi_signal_id
    report["false_positives"] = false_positives
    # REQ-PAI-8: components rated at a neighbour's criticality until someone
    # records who judged their own.
    report["criticality_queue"] = criticality_queue(args.ksi_signal)
    # Name the inventory component each finding affects, so the trust center can
    # place findings on the boundary map. Resolution only; scoring is unchanged.
    component_index = build_component_index(args.ksi_signal)
    tf_components = tf_components_of(args.ksi_signal)
    for section in ("false_positives",):
        for f in report.get(section) or []:
            if isinstance(f, dict):
                cid = resolve_component(f, component_index, tf_components)
                if cid:
                    f["component_id"] = cid
    # Provenance for the PAIN derivation: which classifier produced these N-levels
    # and which governed config calibrated it. CVE findings with a CVSS vector are
    # scored by the CVSS-Environmental method; vectorless IaC/config/DAST findings
    # keep the documented severity-proxy fallback. LEV is the EPSS union (>=
    # threshold OR active-exploitation), with a severity-proxy fallback where EPSS
    # is unavailable.
    report["methodology"] = {
        "pain_classifier": "method-default-tables",
        "pain_classifier_method": ("severity band from the CVSS base score (a governed per-check vector for "
                                   "configuration findings), else the scanner's severity, else Critical -> "
                                   "combining table by criticality tier (PII or CUI, or no tier, is critical; "
                                   "a component is at least as critical as what it can act on, REQ-PAI-8) -> scale "
                                   "mapping by number of agencies; a fully mitigated finding takes the scale's "
                                   "lowest level and a false positive is not rated (REQ-PAI-1)"),
        "agency_scope": AGENCY_SCOPE_NOTE,
        "lev_method": ("Figure 7, first match deciding: fully mitigated -> known exploited -> exploitation "
                       "observed -> floor (IRV and AV:N/PR:N/UI:N with direct impact) -> no direct impact "
                       "-> assumed automatable (IRV, a score below threshold, and AV, PR or UI unknown; VER-EVA-AIA) "
                       "-> EPSS >= threshold -> no score = LEV"),
        "epss_feed": {"model_version": getattr(epss_scores, "model_version", None),
                      "score_date": getattr(epss_scores, "score_date", None)},
        "check_records_in_force": sum(1 for r in check_records.values() if r["in_force"]),
        "check_records_sha256": hashlib.sha256(Path(args.check_records or DEFAULT_CHECK_RECORDS).read_bytes()).hexdigest(),
        "setting_lev_method": ("a finding with no advisory is a setting: fully mitigated -> exploitation observed "
                               "-> floor (network precondition on a reachable component) -> override -> no check "
                               "record in force = LEV -> holders, senders or identities unresolved = LEV -> an open "
                               "LEV finding upstream = LEV -> else NLEV; the chain is settled from footholds (findings "
                               "LEV for a reason of their own), so a cycle with no foothold behind it is NLEV "
                               "(REQ-LEV-9 to REQ-LEV-12)"),
        "check_vectors_in_force": len(check_vectors),
        "check_vectors_sha256": hashlib.sha256(Path(args.check_vectors or DEFAULT_CHECK_VECTORS).read_bytes()).hexdigest(),
        "lev_overrides_in_force": len(lev_overrides),
        "exploitation_assessment": exploitation,
        "epss_threshold": pain_config["epss_threshold"],
        "epss_threshold_rationale": pain_config["epss_threshold_rationale"],
        "epss_scores_loaded": len(epss_scores),
        "pain_config_version": pain_config["version"],
        "pain_config_sha256": pain_config_sha256,
        "fedramp_rules": rules_pin(),
        "reference": pain_config.get("method_reference", ""),
        "gates": _gates.published_view(gates),
    }

    # Apply each blocking finding's governed mode before writing, so a
    # detect-and-recover event lands in the report it belongs to.
    hard = []
    for tid in blocking:
        check = BLOCK_RULE_CHECK.get(blocking.rules.get(tid))
        if check is None or _gates.blocks(gates, check):
            hard.append(tid)
        else:
            _gates.record_event(gates, check, f"{tid} is blocking-tier")
    # Detect-and-recover events from this run so far (REQ-GAT-1): published,
    # never hidden. Empty unless the workflow collects them.
    events_file = os.environ.get(_gates.EVENTS_ENV)
    report["methodology"]["gate_events"] = _gates.read_events(events_file) if events_file else []
    # REQ-GOV-2: the profile this report conforms to, and the results of that
    # profile's conformance tests it was built under.
    report["methodology"]["profile"] = load_conformance(args.conformance) if args.conformance else None
    # G7: what each detection input was when this report was built (T52).
    report["methodology"]["detection"] = (json.loads(Path(args.detection).read_text())
                                          if args.detection else None)

    output_path = Path(args.output)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=False))
    s = report["summary"]
    print(f"vdr-report.json: {s['open_findings']} open finding(s), {s['blocking']} blocking, "
          f"{s['risk_accepted_findings']} risk-accepted finding(s), {s['suppressed_checks']} suppressed check(s)")

    # VER-TFR-MHR: also emit a human-readable rendering (the JSON alone does not
    # satisfy the "human readable" obligation).
    if args.md_output:
        Path(args.md_output).write_text(render_markdown(report) + "\n")
        print("vdr-report.md: human-readable rendering written")

    # A blocking finding stops the build only if its gate check runs in block
    # mode; a recorded detect-and-recover mode published it above.
    if hard:
        print(f"::error::VDR build-block: {len(hard)} finding(s) exceed Class {report['class']} tolerance: {', '.join(hard)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())