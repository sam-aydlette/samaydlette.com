#!/usr/bin/env python3
# =============================================================================
# SECURE CONFIGURATION GUIDE BUILDER  (CR26 SCG-*, CMU-CSO-CMD)
# =============================================================================
# Writes the Secure Configuration Guide as JSON (SCG-ENH-MRG) and Markdown
# from data/secure-configuration.json and the cryptographic modules in
# data/cds/offering.json. The guide proper is the register's `customer`
# section: what a customer of the offering gets and can configure (FRD-TLA
# places top-level administrative accounts within the offering, for a customer
# organization). The register's `accounts` and `settings` are the provider's
# own hardening baseline, published beside it and compared live, and labelled
# as not customer settings. The deploy publishes both under /.well-known/
# (SCG-CSO-PUB), and the CPO links the Markdown (SCG-CSO-AUP). The release
# history is the register's git log (SCG-ENH-VRH), so the build refuses a
# shallow clone. Fails closed on an incomplete entry: a guide with a blank
# recommendation, an unknown account or check, or a module whose validation
# status is unrecorded is never published.
#
#   build-scg.py --output secure-configuration-guide.json --md-output secure-configuration-guide.md
# =============================================================================

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from _common import fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
REGISTER = REPO / "data" / "secure-configuration.json"
OFFERING = REPO / "data" / "cds" / "offering.json"
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"
GATES = REPO / "infrastructure" / "schemas" / "gate-modes.json"
POLICY_DIR = REPO / "infrastructure" / "policy"
BASE = "https://samaydlette.com/.well-known/"

ACCOUNT_FIELDS = ("id", "kind", "name", "named", "access", "configure", "operate", "decommission")
CUSTOMER_FIELDS = ("offering", "top_level_administrative_accounts", "privileged_accounts")
CUSTOMER_SETTING_FIELDS = ("id", "setting", "recommended", "implication", "changed_by")
CHANGED_BY = ("user", "provider")
SETTING_FIELDS = ("id", "account", "operable_by", "setting", "recommended", "implication", "set_by")
KINDS = ("top-level", "privileged")
CMVP_STATUSES = ("validated", "not-validated", "not-confirmed")
SOURCES = ("runtime", "github", "not-observed")
OPS = ("eq", "gte", "lte", "empty", "eq_fact")
# The facts the nightly's GitHub read reports (scripts/system/check-manual-settings.py evaluate_github).
GITHUB_FACTS = ("prod_required_reviewers", "evidence_nightly_branches", "main_required_checks",
                "main_checks_enforced_for")


def _expected_errors(sid, e):
    """A setting's machine-comparable form (SCG-ENH-MRG): what scripts/package/compare-scg.py
    checks a live value against."""
    if not isinstance(e, dict) or e.get("source") not in SOURCES:
        return [f"setting {sid!r} has no expected.source (one of {SOURCES})"]
    if e["source"] == "not-observed":
        return [] if str(e.get("reason", "")).strip() else [f"setting {sid!r} is not observed without a reason"]
    errors = []
    asserts = e.get("assert") or []
    if not asserts:
        errors.append(f"setting {sid!r} has no expected.assert")
    if e["source"] == "runtime" and not (e.get("select") or {}).get("type"):
        errors.append(f"setting {sid!r} selects no inventory type")
    report = e.get("report", [])
    if not isinstance(report, list) or not all(isinstance(n, str) and n for n in report) \
            or (report and e["source"] != "runtime"):
        errors.append(f"setting {sid!r} expected.report must list runtime fact names")
    for a in asserts + ([e["when"]] if e.get("when") else []):
        if a.get("op") not in OPS:
            errors.append(f"setting {sid!r} op {a.get('op')!r} is not one of {OPS}")
        if not a.get("fact"):
            errors.append(f"setting {sid!r} asserts no fact")
        if a.get("op") in ("eq", "gte", "lte", "eq_fact") and "value" not in a:
            errors.append(f"setting {sid!r} {a.get('op')} has no value")
        if e["source"] == "github" and a.get("fact") not in GITHUB_FACTS:
            errors.append(f"setting {sid!r} names GitHub fact {a.get('fact')!r}, which the nightly does not read")
    return errors


def _fail(msg):
    sys.exit(f"build-scg: {msg} (fail-closed)")


def known_checks(policy_dir=POLICY_DIR, gates=GATES):
    """Every check a setting may cite: the runtime policy's rule ids and the
    gate register's checks."""
    ids = set()
    for f in Path(policy_dir).glob("runtime_status*.rego"):
        if not f.name.endswith("_test.rego"):
            ids |= set(re.findall(r"^#\s+id:\s*(\S+)", f.read_text(), re.M))
    ids |= {g["check"] for g in json.loads(Path(gates).read_text())["checks"]}
    return ids


def _customer_errors(reg):
    """The guide proper (SCG-CSO-RSC): the customer's accounts and settings. Each
    customer setting is compared through a baseline setting's `expected` or says
    why it is not observed (SCG-ENH-MRG)."""
    c = reg.get("customer")
    if not isinstance(c, dict):
        return ["the register has no customer section"]
    errors = [f"customer section has no {f}" for f in CUSTOMER_FIELDS if not str(c.get(f, "")).strip()]
    if not c.get("accounts"):
        errors.append("customer section names no account")
    for a in c.get("accounts") or []:
        errors += [f"customer account {a.get('id')!r} has no {f}"
                   for f in ACCOUNT_FIELDS if f != "kind" and not str(a.get(f, "")).strip()]
    baseline = {s.get("id"): s for s in reg.get("settings", [])}
    for s in c.get("settings") or []:
        sid = s.get("id")
        errors += [f"customer setting {sid!r} has no {f}"
                   for f in CUSTOMER_SETTING_FIELDS if not str(s.get(f, "")).strip()]
        if s.get("changed_by") not in CHANGED_BY:
            errors.append(f"customer setting {sid!r} changed_by {s.get('changed_by')!r} is not one of {CHANGED_BY}")
        if s.get("baseline"):
            if s["baseline"] not in baseline:
                errors.append(f"customer setting {sid!r} names unknown baseline setting {s['baseline']!r}")
        elif not str(s.get("not_observed", "")).strip():
            errors.append(f"customer setting {sid!r} has neither a baseline setting nor a not_observed reason")
    return errors


def validate(reg, modules, checks):
    errors = _customer_errors(reg)
    if not str(reg.get("version", "")).strip():
        errors.append("the register has no version")
    accounts = reg.get("accounts", [])
    ids = [a.get("id") for a in accounts]
    for a in accounts:
        for f in ACCOUNT_FIELDS:
            if not str(a.get(f, "")).strip():
                errors.append(f"account {a.get('id')!r} has no {f}")
        if a.get("kind") not in KINDS:
            errors.append(f"account {a.get('id')!r} kind {a.get('kind')!r} is not one of {KINDS}")
    if not any(a.get("kind") == "top-level" for a in accounts):
        errors.append("no top-level administrative account")
    seen = set()
    for s in reg.get("settings", []):
        sid = s.get("id")
        if sid in seen:
            errors.append(f"setting {sid!r} is listed twice")
        seen.add(sid)
        for f in SETTING_FIELDS:
            if not str(s.get(f, "")).strip():
                errors.append(f"setting {sid!r} has no {f}")
        if s.get("account") not in ids:
            errors.append(f"setting {sid!r} names unknown account {s.get('account')!r}")
        if s.get("operable_by") not in KINDS:
            errors.append(f"setting {sid!r} operable_by {s.get('operable_by')!r} is not one of {KINDS}")
        if not isinstance(s.get("checked_by"), list):
            errors.append(f"setting {sid!r} has no checked_by list (an empty list means not checked live)")
        for c in s.get("checked_by") or []:
            if c not in checks:
                errors.append(f"setting {sid!r} cites unknown check {c!r}")
        errors += _expected_errors(sid, s.get("expected"))
    if not any(s.get("operable_by") == "top-level" for s in reg.get("settings", [])):
        errors.append("no setting operable only by a top-level administrative account")
    if not modules:
        errors.append("no cryptographic modules recorded")
    for m in modules:
        cm = m.get("cmvp") or {}
        name = m.get("module")
        if cm.get("status") not in CMVP_STATUSES:
            errors.append(f"module {name!r} has no CMVP status (one of {CMVP_STATUSES})")
        if not cm.get("checked_on"):
            errors.append(f"module {name!r} has no checked_on date")
        if cm.get("status") == "validated" and not (cm.get("certificate") and cm.get("source")):
            errors.append(f"module {name!r} is marked validated without a certificate and source")
        if not m.get("services"):
            errors.append(f"module {name!r} names no services")
    return errors


def _is_shallow():
    out = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                         cwd=REPO, capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        _fail(f"not a git checkout ({out.stderr.strip()}); refusing to guess the release history")
    return out.stdout.strip() == "true"


def release_history(path=REGISTER):
    """Every commit that changed the register, newest first."""
    out = subprocess.run(["git", "log", "--format=%cs%x09%H%x09%s", "--", str(path)],
                         cwd=REPO, capture_output=True, text=True, timeout=20)
    rows = [line.split("\t", 2) for line in out.stdout.splitlines() if line.strip()]
    if out.returncode != 0 or not rows:
        _fail(f"no git history for {path}")
    return [{"date": d, "commit": c, "change": s} for d, c, s in rows]


def build(reg, modules, history):
    accounts = {a["id"]: a for a in reg["accounts"]}
    settings = [dict(s, account_name=accounts[s["account"]]["name"],
                     checked_live=bool(s["checked_by"])) for s in reg["settings"]]
    by_id = {s["id"]: s for s in settings}
    customer = dict(reg["customer"], settings=[
        dict(s, expected=by_id[s["baseline"]]["expected"]) if s.get("baseline") else s
        for s in reg["customer"]["settings"]])
    return {
        "guide_type": "secure-configuration-guide",
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),  # CDS-CSO-FID
        "rules": ["SCG-CSO-RSC", "SCG-CSO-PUB", "SCG-CSO-AUP", "SCG-ENH-MRG", "SCG-ENH-EXP", "CMU-CSO-CMD"],
        "version": reg["version"],
        "last_changed": history[0]["date"],
        "release_history": history,
        "how_to_obtain_and_use": {
            "obtain": [BASE + "secure-configuration-guide.json", BASE + "secure-configuration-guide.md"],
            "use": ("`customer` is the guide for customers: the accounts a customer gets, that it gets no top-level "
                    "administrative or privileged account, and the settings that protect its account, each with "
                    "who changes it and how it is compared (through a baseline setting's `expected`, or "
                    "`not_observed` with the reason). `accounts` and `settings` are the provider's own hardening "
                    "baseline, not customer settings. Each setting, by its stable `id`, gives its recommended value in prose and in `expected`, "
                    "its machine-comparable form: the facts to read, from the runtime emitter's export "
                    "(" + BASE + "security-settings.json) or the nightly's GitHub read, and the value each must "
                    "have; `not-observed` says why a setting cannot be read. scripts/package/compare-scg.py in the "
                    "repository compares the export with this guide, and the evidence nightly runs it twice a "
                    "day (scg.compare). `checked_by` names the checks that already read the setting live. "
                    "`release_history` lists every change to the register."),
        },
        "customer": customer,
        "provider_baseline": ("`accounts` and `settings` below are the provider's own accounts and their "
                              "hardening baseline, published for transparency and compared live twice a day. "
                              "No customer can operate them."),
        "accounts": reg["accounts"],
        "settings": settings,
        "cryptographic_modules": modules,
    }


def _expected_text(e):
    if e["source"] == "not-observed":
        return "not observed: " + e["reason"]
    parts = [f"`{a['fact']}` {a['op']}" + (f" `{json.dumps(a['value'])}`" if "value" in a else "") for a in e["assert"]]
    when = e.get("when")
    lead = f"{e['source']}" + (f" ({e['select']['type']})" if e.get("select") else "")
    return lead + ": " + "; ".join(parts) + (f" where `{when['fact']}` {when['op']} `{json.dumps(when['value'])}`"
                                              if when else "") + (
        "; reported, not compared: " + ", ".join(f"`{n}`" for n in e["report"]) if e.get("report") else "") + (
        f". {e['partial']}" if e.get("partial") else "")


def markdown(g):
    out = ["# Secure Configuration Guide", "",
           f"Version {g['version']}, last changed {g['last_changed']}. FedRAMP ID: {g['fedramp_id']}.", "",
           "This is a proof of concept, not an authorized system. Source of truth: "
           "`secure-configuration-guide.json` beside this file.", "",
           "## How to obtain and use this guide (SCG-CSO-AUP)", "",
           "Both forms are public, with no access request: "
           + " and ".join(f"<{u}>" for u in g["how_to_obtain_and_use"]["obtain"]) + ".", "",
           g["how_to_obtain_and_use"]["use"], "",
           "## For customers (SCG-CSO-RSC)", "", g["customer"]["offering"], "",
           f"- **Top-level administrative accounts:** {g['customer']['top_level_administrative_accounts']}",
           f"- **Privileged accounts:** {g['customer']['privileged_accounts']}", ""]
    for a in g["customer"]["accounts"]:
        out += [f"### {a['name']}", "", a["named"], "",
                f"- **Access:** {a['access']}", f"- **Configure:** {a['configure']}",
                f"- **Operate:** {a['operate']}", f"- **Decommission:** {a['decommission']}", ""]
    out += ["### Settings that protect a customer account", "",
            "| Setting | Changed by | Recommended | Why it matters | Compared against |", "|---|---|---|---|---|"]
    for s in g["customer"]["settings"]:
        compared = _expected_text(s["expected"]) if s.get("expected") else "not observed: " + s["not_observed"]
        out.append("| {} | {} | {} | {} | {} |".format(
            *(str(v).replace("|", "\\|") for v in (s["setting"], s["changed_by"], s["recommended"],
                                                    s["implication"], compared))))
    out += ["", "## Provider hardening baseline (not customer settings)", "", g["provider_baseline"], "",
            "### Provider accounts", ""]
    for a in g["accounts"]:
        out += [f"#### {a['name']} ({a['kind']})", "", a["named"], "",
                f"- **Access:** {a['access']}", f"- **Configure:** {a['configure']}",
                f"- **Operate:** {a['operate']}", f"- **Decommission:** {a['decommission']}", ""]
    for kind, title in (("top-level", "Provider settings only a top-level account can change"),
                        ("privileged", "Provider settings privileged accounts change")):
        out += [f"### {title}", "", "| Setting | Account | Recommended | Why it matters | Set by | Checked live by | "
                "Compared against |", "|---|---|---|---|---|---|---|"]
        for s in g["settings"]:
            if s["operable_by"] == kind:
                checked = ", ".join(f"`{c}`" for c in s["checked_by"]) or "not checked live"
                out.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                    *(str(v).replace("|", "\\|") for v in (s["setting"], s["account_name"], s["recommended"],
                                                         s["implication"], s["set_by"], checked,
                                                         _expected_text(s["expected"])))))
        out.append("")
    out += ["## Cryptographic modules (CMU-CSO-CMD)", "",
            "| Module | Services | Validation | Protects app data | Role |", "|---|---|---|---|---|"]
    for m in g["cryptographic_modules"]:
        out.append("| {} | {} | {} | {} | {} |".format(
            *(str(v).replace("|", "\\|") for v in (m["module"], ", ".join(m["services"]), m["validation"],
                                                    "yes" if m.get("protects_app_data") else "no",
                                                    m.get("role", "")))))
    out += ["", "The Silk Reeling app has no real users; its data stands in for customer data in this "
            "demonstration.", "", "## Release history (SCG-ENH-VRH)", "", "| Date | Commit | Change |", "|---|---|---|"]
    for h in g["release_history"]:
        change = h["change"].replace("|", "\\|")
        out.append(f"| {h['date']} | `{h['commit'][:7]}` | {change} |")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--register", default=str(REGISTER))
    ap.add_argument("--offering", default=str(OFFERING))
    ap.add_argument("--output", default="secure-configuration-guide.json")
    ap.add_argument("--md-output", default="secure-configuration-guide.md")
    a = ap.parse_args(argv)
    reg = json.loads(Path(a.register).read_text())
    modules = json.loads(Path(a.offering).read_text()).get("cryptographic_modules", [])
    errors = validate(reg, modules, known_checks())
    if errors:
        _fail("; ".join(errors))
    if _is_shallow():
        _fail("shallow clone; the release history needs full history (actions/checkout fetch-depth: 0)")
    guide = build(reg, modules, release_history(Path(a.register).resolve()))
    Path(a.output).write_text(json.dumps(guide, indent=2) + "\n")
    Path(a.md_output).write_text(markdown(guide))
    print(f"secure-configuration-guide: {len(guide['settings'])} settings, "
          f"{len(guide['cryptographic_modules'])} modules, version {guide['version']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
