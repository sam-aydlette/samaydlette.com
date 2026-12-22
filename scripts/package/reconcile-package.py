#!/usr/bin/env python3
"""Reconciliation, package layer: the FedRAMP files agree with the inventory, each other and the decision register.

  (a) signal binding  — the KSI signal carries exactly the collected inventory, so the system gate's live
                        comparison holds for the published inventory too
  (b) referential     — every component a VDR finding names resolves to an inventory entry
  (c) suppressions    — every suppressed Checkov finding is categorized as exactly one of risk-accepted /
                        false-positive / remediated, consistently across .checkov.yaml, the decision register
                        (data/system/decisions.json) and the VDR
  (d) impact level    — one identical impact level across the signal, VDR, SDR and CPO; nothing asserts the
                        system is Low (the trust gate checks the Trust Center page)
  (e) binding         — the VDR, SDR and CPO are built from one inventory signal_id and carry it
  (h) finding coverage — every VDR finding carries a decision_id that resolves to an in-force record in the
                        decision register
  (j) decision reference validity — every DEC-NNN or POAM-NNN mentioned anywhere in a generated artifact
                        resolves to the decision register by id or former_id (or is an explicitly retired ID),
                        so a typo'd or vanished cross-reference cannot publish silently

Usage:
  reconcile-package.py --artifacts-dir infrastructure --system-handoff build/system/reconcile-system.json \
                       --collected build/system/inventory-components.json        (CI)
  reconcile-package.py --artifacts-dir DIR --decisions decisions.json            (outside verification: (a) and (i)
                                                                                  are deferred)

Exit 0 only if every invariant it checks holds; it then writes its hand-off (build/package/reconcile-package.json),
carrying the system gate's forward. Each check is a pure function so the unit tests can drive it with fixtures.
See scripts/lib/_reconcile.py for the three gates.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "system"))
import _decisions  # noqa: E402
import _gates  # noqa: E402
import _redact  # noqa: E402
from _reconcile import (arn_key, fail, governed, inventory_component_ids, inventory_native_ids,  # noqa: E402
                        load_json, normalize_impact, read_handoff, write_handoff)

# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
REPO = Path(__file__).resolve().parents[2]
GATE_MODES = REPO / "infrastructure" / "schemas" / "gate-modes.json"

HANDOFF = REPO / "build" / "package" / "reconcile-package.json"


# ----------------------------------------------------------------------------
# (a) signal binding — the signal carries exactly the collected inventory
# ----------------------------------------------------------------------------
def check_a_signal_carries_inventory(signal, collected):
    """The system gate compares live AWS with the collected inventory; this closes the loop to the signal that is
    published. Both sides are compared redacted, as the signal is."""
    violations = []
    want_ids = {_redact.redact_text(c) for c in inventory_component_ids(collected)}
    have_ids = {_redact.redact_text(c) for c in inventory_component_ids(signal)}
    for cid in sorted(want_ids - have_ids):
        violations.append(f"(a) collected component {cid} is not in the KSI signal")
    for cid in sorted(have_ids - want_ids):
        violations.append(f"(a) KSI signal component {cid} was not collected")
    want = {arn_key(n) for n in inventory_native_ids(collected)}
    have = {arn_key(n) for n in inventory_native_ids(signal)}
    for nid in sorted(want ^ have):
        side = "missing from" if nid in want else "extra in"
        violations.append(f"(a) resource {_redact.redact_text(nid)} is {side} the KSI signal")
    return violations


# ----------------------------------------------------------------------------
# (b) referential — every component a VDR finding names is in the inventory
# ----------------------------------------------------------------------------
def check_b_referential(signal, vdr):
    """A finding that names a component must name one the inventory has: a
    finding attributed to a component outside the boundary, or to a stale ID,
    would publish risk against nothing. A finding the builder could not resolve
    carries component_id null and unresolved_component true (it is queued and
    rated fail-safe); that is reported, not invented."""
    violations = []
    known = inventory_component_ids(signal)
    for f in _all_vdr_findings(vdr):
        cid = f.get("component_id")
        if cid is not None and cid not in known:
            violations.append(f"(b) VDR finding {f.get('tracking_id', '?')!r} names component {cid!r}, "
                              "which is not in the inventory")
    return violations


# ----------------------------------------------------------------------------
# (c) suppression categorization
# ----------------------------------------------------------------------------
def parse_checkov_skips(checkov_yaml_text):
    """Pull the CKV ids under skip-check: from .checkov.yaml (no yaml dep)."""
    skips = []
    in_block = False
    for line in checkov_yaml_text.splitlines():
        s = line.strip()
        if s.startswith("skip-check:"):
            in_block = True
            continue
        if in_block:
            m = re.match(r"-\s*(CKV[_A-Z0-9]+)", s)
            if m:
                skips.append(m.group(1))
            elif s and not s.startswith("#") and not s.startswith("-"):
                in_block = False
    return skips


def check_c_suppressions(checkov_skips, register, vdr):
    """Every suppressed Checkov finding is categorized exactly once and the
    sources agree. The categories come from the decision register
    (data/system/decisions.json, in-force records' applies_to.check_ids):
      risk-accepted  -> the check resolves to a risk-accepted record, and that
                        record's ID is a non-null decision_id in the VDR
      false-positive -> the check resolves to a false-positive record
      remediated     -> suppression removed (so not in checkov_skips at all)
    """
    violations = []
    accepted, false_pos = _decisions.check_maps(register)
    vdr_decision_ids = {r.get("decision_id") for r in vdr.get("risk_accepted", []) if r.get("decision_id")}
    for ckv in checkov_skips:
        is_fp = ckv in false_pos
        dec_id = accepted.get(ckv)
        is_ra = dec_id is not None
        if is_fp and is_ra:
            violations.append(f"(c) {ckv} is categorized as BOTH false-positive and risk-accepted")
            continue
        if not is_fp and not is_ra:
            violations.append(f"(c) suppressed {ckv} is uncategorized (no in-force risk-accepted or "
                              "false-positive record in data/system/decisions.json)")
            continue
        if is_ra and dec_id not in vdr_decision_ids:
            violations.append(f"(c) {ckv} -> {dec_id} but {dec_id} has no non-null decision_id in the VDR")
    return violations


# ----------------------------------------------------------------------------
# (d) impact level identical; nothing asserts Low
# ----------------------------------------------------------------------------
def extract_impacts(signal, sdr, cpo, vdr):
    impacts = {}
    impacts["signal"] = normalize_impact(
        signal.get("categorization", {}).get("impact_level"))
    impacts["sdr"] = normalize_impact(sdr.get("impact_level"))
    impacts["cpo"] = normalize_impact(cpo.get("impact_level"))
    impacts["vdr"] = normalize_impact(vdr.get("impact_level") or
                                      ("class " + vdr.get("class", "")).strip())
    # The Trust Center page's statement of the impact level is the trust gate's
    # half of (d) (scripts/trust/reconcile-trust.py).
    return impacts


def check_d_impact(signal, sdr, cpo, vdr, expected="moderate"):
    violations = []
    impacts = extract_impacts(signal, sdr, cpo, vdr)
    for art, val in impacts.items():
        if val is None:
            violations.append(f"(d) {art} carries no extractable impact level")
        elif val != expected:
            violations.append(f"(d) {art} impact level is {val!r}, expected {expected!r}")
    return violations


# ----------------------------------------------------------------------------
# (e) binding — all artifacts carry the one inventory signal_id
# ----------------------------------------------------------------------------
def check_e_binding(signal, sdr, cpo, vdr):
    violations = []
    sid = signal.get("signal_id")
    if not sid:
        return ["(e) signal has no signal_id"]
    for art, doc in (("vdr", vdr), ("sdr", sdr), ("cpo", cpo)):
        got = doc.get("ksi_signal_id")
        if got != sid:
            violations.append(f"(e) {art} signal_id {got!r} != inventory signal_id {sid!r}")
    return violations


def _all_vdr_findings(vdr):
    """Every finding the VDR carries, across all disposition buckets."""
    return (list(vdr.get("findings", []) or [])
            + list(vdr.get("risk_accepted", []) or [])
            + list(vdr.get("false_positives", []) or []))


def check_h_finding_coverage(vdr, register):
    """(h) Every VDR finding — open, risk-accepted, or false-positive — must
    carry a decision_id that resolves to an in-force record in the decision
    register (data/system/decisions.json). This is the invariant whose absence let 18
    inline-suppressed / tfsec findings publish as open with a null reference: a
    suppressed finding with no recorded decision, and an open finding with no
    decision, both fail closed here."""
    violations = []
    in_force = {r["id"] for r in _decisions.in_force(register)}
    known = set(_decisions.records(register))
    for f in _all_vdr_findings(vdr):
        ref = f.get("decision_id")
        tid = f.get("tracking_id", "?")
        disp = f.get("current_disposition") or f.get("final_disposition") or "open"
        if not ref:
            violations.append(f"(h) VDR finding {tid!r} (disposition {disp}) has no decision_id")
        elif ref not in known:
            violations.append(f"(h) VDR finding {tid!r} references {ref} which is not in the decision register")
        elif ref not in in_force:
            violations.append(f"(h) VDR finding {tid!r} references {ref}, a closed decision")
    return violations


# ----------------------------------------------------------------------------
# (j) decision reference validity — narrative cross-references resolve
# ----------------------------------------------------------------------------
# Generators embed decision IDs in narrative strings (baseline_configuration,
# SDR statements, VDR dispositions) as traceability pointers. A DEC-NNN must be
# a record in the decision register; a POAM-NNN (from before the register) must
# be a record's former_id, or an explicitly retired ID.
RETIRED_POAM_IDS = {"POAM-016"}

_DECISION_REF_RE = re.compile(r"\b(?:DEC|POAM)-\d{3}\b")


def check_j_decision_id_validity(signal, sdr, cpo, vdr, register):
    """(j) Every DEC-NNN or POAM-NNN string in a generated artifact resolves to
    the decision register (by id or former_id) or is an explicitly retired ID."""
    ok = set(_decisions.by_any_id(register)) | RETIRED_POAM_IDS
    violations = []
    for name, art in (("signal", signal), ("sdr", sdr), ("cpo", cpo), ("vdr", vdr)):
        refs = set(_DECISION_REF_RE.findall(json.dumps(art)))
        for ref in sorted(refs - ok):
            violations.append(
                f"(j) {name} references {ref}, which is neither a decision record nor a retired ID")
    return violations


def run_all(signal, sdr, cpo, vdr, checkov_text, register, collected=None):
    violations = []
    violations += check_d_impact(signal, sdr, cpo, vdr)
    violations += check_e_binding(signal, sdr, cpo, vdr)
    violations += check_b_referential(signal, vdr)
    violations += check_c_suppressions(parse_checkov_skips(checkov_text), register, vdr)
    violations += check_h_finding_coverage(vdr, register)
    violations += check_j_decision_id_validity(signal, sdr, cpo, vdr, register)
    if collected is not None:
        violations += check_a_signal_carries_inventory(signal, collected)
    return violations


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifacts-dir", default="infrastructure",
                    help="dir holding ksi-signal.json, vdr-report.json, security-decision-record.json, "
                         "certification-package-overview.json")
    ap.add_argument("--checkov", default=str(REPO / ".checkov.yaml"),
                    help="path to .checkov.yaml (overridable for hermetic tests)")
    ap.add_argument("--decisions", default=str(_decisions.DEFAULT_PATH),
                    help="the decision register (overridable for hermetic tests); missing or invalid fails closed")
    ap.add_argument("--system-handoff", default=None,
                    help="the system gate's hand-off; without it, (a) and (i) are recorded as deferred")
    ap.add_argument("--collected", default=None,
                    help="the inventory the system gate compared with live AWS; required when it checked (a)")
    ap.add_argument("--handoff", default=str(HANDOFF), help="where to record what held, for the trust gate")
    args = ap.parse_args(argv)
    gates = _gates.load_gate_modes(default=GATE_MODES)

    earlier = (read_handoff(args.system_handoff, "system") if args.system_handoff
               else {"held": [], "deferred": ["a", "i"]})
    if "a" in earlier["held"] and not args.collected:
        sys.exit("::error::reconcile: the system gate checked (a) against a collected inventory this gate was not "
                 "given (--collected); the signal cannot be bound to it (fail-closed)")

    d = Path(args.artifacts_dir)
    try:
        signal = load_json(d / "ksi-signal.json")
        vdr = load_json(d / "vdr-report.json")
        sdr = load_json(d / "security-decision-record.json")
        cpo = load_json(d / "certification-package-overview.json")
        collected = load_json(args.collected) if args.collected else None
    except FileNotFoundError as e:
        print(f"reconcile: missing artifact: {e}", file=sys.stderr)
        return 2
    checkov_text = Path(args.checkov).read_text()
    register = _decisions.load(args.decisions)

    violations = governed(run_all(signal, sdr, cpo, vdr, checkov_text, register, collected), gates)
    if violations:
        return fail(violations)
    write_handoff(args.handoff, "package", {"b", "c", "d", "e", "h", "j"}, set(), earlier, gates)
    print("reconciliation (package) OK — invariants b-e,h,j hold across signal/VDR/SDR/CPO/decisions"
          + (" and the signal carries the collected inventory (a)" if collected is not None else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
