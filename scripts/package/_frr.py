"""The FedRAMP rule records: data/frr-records.json (SDR-CSO-FRR).

One record per FedRAMP rule that applies to this system (20x, Program path,
Class C), with one of five statuses (CLAUDE.md, proof-of-concept latitude):

  Implemented       a real mechanism ran on real inputs, and evidence exists;
  Partially Implemented
                    a real mechanism covers part of the rule, with evidence;
                    `partial` says what is met and the target date (or TBD),
                    and `gaps` what is missing, the reason, the resulting risk
                    to customers and the plan (SDR-CSO-FRR). Not met;
  Not Demonstrated  buildable and not built yet; `gaps` lists what is missing,
                    each with the check that closes it, and `built` says what
                    is in place, with evidence;
                    `acceptance` records a senior official's
                    acceptance of that gap, which does not make the rule met;
  Impractical       one engineer with cheap AWS cannot meet it; `impractical`
                    names the reasons (one-person, no-budget with its cost,
                    no-outside-party), why, and what was built anyway;
  Not Applicable    the rule's trigger cannot happen here; `not_applicable`
                    names the missing trigger.

Facts here, decision in Rego (the ScubaGoggles pattern):

- `load` holds the register to its shape, fail-closed, stdlib only: the record
  set equals the applicable rules in the pinned corpus (a re-pinned corpus that
  adds a rule cannot be published past), fields belong to their status, and no
  text carries an AWS account ID or an outside email address (the SDR is
  published). `make check` runs it through the tests.
- `facts` adds what Python can observe: whether each piece of evidence
  resolves in this repository.
    test      tests/<file>.py::<test>[::<method>]  a test function that exists
    step      <workflow>.yml#<step name>          a step in .github/workflows/
    artifact  .well-known/<name>                  a freshness-governed artifact
    decision  DEC-NNN                             an in-force decision record
- A record that is not met lists its `gaps`. Each gap says what is missing and
  names the check that closes it (`until`), so the published text is written from
  the checks that still fail and never from memory. The kinds:
    artifact, step, test   as above, except that a step counts wherever it runs,
                           so moving it to another workflow hides nothing
    rule      <rule ID>    another rule that must be Implemented first; `*` is
                           every other applicable rule, Implemented or Not Applicable
    ksi       *            every KSI has two passing automated methods (the deploy
                           supplies the count)
    method    <method>     KSIs only: an automated method registered for that KSI
    published <artifact>   a value in a published artifact (`path`, with `equals`
                           or `at_least`). Only the build that holds the verified
                           published manifest can check it; elsewhere it is unknown
    run       <text>       what a real run must still show and nothing here can check
  A published or run gap carries `recheck_by`; `--overdue` fails once that date
  passes. The claim check does not, so a date never stops an unrelated deploy.
- A closed gap never raises a status. The claim check refuses a record that still
  lists something the repository now holds. When the published evidence closes the
  last gap, the record says it is ready for the operator's review. `review` says
  the same by hand, for a record with no gap left.
- `claims` asks policies/compliance/claims.rego which records claim more than
  their fields support. The deploy gate (`--claims`) fails on any.
"""

import ast
import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "system"))
import _decisions  # noqa: E402
import _freshness  # noqa: E402
import _redact  # noqa: E402
import _rules  # noqa: E402
import _triage  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DEFAULT_PATH = REPO / "data" / "frr-records.json"
SCHEMA_PATH = REPO / "infrastructure" / "schemas" / "frr-records.schema.json"
POLICY = REPO / "policies" / "compliance" / "claims.rego"

STATUSES = ("Implemented", "Partially Implemented", "Not Demonstrated", "Impractical", "Not Applicable")
OPERATOR = "Sam Aydlette"
EVIDENCE_KINDS = ("test", "step", "artifact", "decision")
GAP_KINDS = ("test", "step", "artifact", "rule", "ksi", "method", "published", "run")
GAP_KEYS = {"missing", "until", "reason", "risk", "plan"}
# Why a gap is still open, by the kind of check that closes it.
OPEN_BECAUSE = {"test": "Not built yet.", "step": "Not built yet.", "artifact": "Not built yet.",
                "method": "Not built yet.", "rule": "It depends on another rule that is not met.",
                "ksi": "Some KSIs are short of two passing methods.",
                "published": "The published evidence does not show it yet.",
                "run": "No run has shown it yet."}
GAP_STATUSES = ("Not Demonstrated", "Partially Implemented")
SIGNOFF_KEYS = {"by", "on"}
ACCEPTANCE_KEYS = {"by", "on", "review_by"}
IMPRACTICAL_KEYS = {"reasons", "why", "cost", "built"}
PARTIAL_KEYS = {"met", "by"}
REVIEW_KEYS = {"proposed", "why", "on"}
# Words about what is missing belong in a gap, where a check retires them.
STALE_RE = re.compile(r"\bmissing:|\bnot (?:yet )?built\b|\bnot yet\b", re.I)
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

TOP_KEYS = {"$schema", "$comment", "schema", "basis", "records"}
RECORD_KEYS = {"frr_id", "status", "implementation", "evidence", "may_rationale", "not_applicable",
               "built", "impractical", "partial", "proposal", "approval", "acceptance", "gaps", "review"}
# The field each status explains itself with; a field for another status is refused.
STATUS_FIELD = {"Implemented": "implementation", "Partially Implemented": "partial",
                "Not Demonstrated": "built",
                "Impractical": "impractical", "Not Applicable": "not_applicable"}
EVIDENCE_KEYS = {"kind", "ref"}

TEST_RE = re.compile(r"^(tests/[A-Za-z0-9_/]+\.py)::([A-Za-z_][A-Za-z0-9_]*)(?:::([A-Za-z_][A-Za-z0-9_]*))?$")
STEP_RE = re.compile(r"^([A-Za-z0-9_.-]+\.ya?ml)#(.+)$")
STEP_LINE_RE = re.compile(r"^\s*-\s+name:\s*(.+?)\s*$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
# Addresses a record may name: the system's own domain and FedRAMP's senders.
EMAIL_DOMAINS = ("samaydlette.com", "fedramp.gov", "gsa.gov")


def _fail(msg):
    raise SystemExit(f"::error::FRR records: {msg} (fail-closed)")


# --- evidence resolution (facts) -----------------------------------------------

@lru_cache(maxsize=None)
def _test_names(path):
    """{function name} and {(class, method)} defined in a test module."""
    tree = ast.parse(Path(path).read_text(), filename=str(path))
    funcs, methods = set(), set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.add(node.name)
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.add((node.name, sub.name))
    return funcs, methods


@lru_cache(maxsize=None)
def _step_names(path):
    names = set()
    for line in Path(path).read_text().splitlines():
        m = STEP_LINE_RE.match(line)
        if m:
            names.add(m.group(1).strip().strip("'\""))
    return names


def _resolve_test(ref, repo):
    m = TEST_RE.match(ref)
    if not m:
        return "is not tests/<file>.py::<test>"
    rel, first, second = m.groups()
    path = repo / rel
    if ".." in rel or not path.is_file():
        return f"{rel} does not exist"
    funcs, methods = _test_names(str(path))
    ok = (first in funcs and first.startswith("test")) if second is None \
        else ((first, second) in methods and second.startswith("test"))
    return None if ok else "names no test function in that file"


def _resolve_step(ref, repo):
    m = STEP_RE.match(ref)
    if not m:
        return "is not <workflow>.yml#<step name>"
    wf, step = m.groups()
    path = repo / ".github" / "workflows" / wf
    if not path.is_file():
        return f"workflow {wf} does not exist"
    return None if step in _step_names(str(path)) else f"no step named {step!r} in {wf}"


def resolver(repo=REPO, decisions_path=None):
    """A function evidence -> None when it resolves, else the reason it doesn't."""
    repo = Path(repo)
    # All three registers: a rule's evidence can be any published artifact, the
    # Trust Center included (accepted in layers.json).
    published = {a["path"] for a in _freshness.load_freshness_config(
        *(repo / "infrastructure" / "schemas" / n
          for n in ("freshness-system.json", "freshness-package.json", "freshness-trust.json")))["artifacts"]}
    in_force = {r["id"] for r in _decisions.in_force(_decisions.load(decisions_path or repo / "data" / "system" / "decisions.json"))}

    def resolve(ev):
        kind, ref = ev["kind"], ev["ref"]
        if kind == "test":
            return _resolve_test(ref, repo)
        if kind == "step":
            return _resolve_step(ref, repo)
        if kind == "artifact":
            return None if ref in published else "is not a freshness-governed published artifact"
        if kind == "decision":
            return None if ref in in_force else "is not an in-force decision record"
        return f"unknown evidence kind {kind!r}"
    return resolve


# --- shape ---------------------------------------------------------------------

def _text(rec, key, where, required=True):
    v = rec.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or not v.strip():
        _fail(f"{where}: {key} must be a non-empty string")
    if _redact.find(v):
        _fail(f"{where}: {key} carries an AWS account ID")
    for m in EMAIL_RE.finditer(v):
        if m.group(1).lower() not in EMAIL_DOMAINS:
            _fail(f"{where}: {key} names an email address outside {list(EMAIL_DOMAINS)}")
    return v


def _signoff(v, where):
    if not isinstance(v, dict) or set(v) != SIGNOFF_KEYS:
        _fail(f"{where} must be {{by, on}}")
    _text(v, "by", where)
    if not isinstance(v.get("on"), str) or not DATE_RE.match(v["on"]):
        _fail(f"{where}.on must be a date (YYYY-MM-DD)")


def _impractical(v, rid):
    """Shape only. Whether the reasons are enough is the claim check's decision."""
    if not isinstance(v, dict) or set(v) - IMPRACTICAL_KEYS:
        _fail(f"{rid}: impractical must be {{reasons, why, cost, built}}")
    if not isinstance(v.get("reasons", []), list) or not all(isinstance(x, str) for x in v.get("reasons", [])):
        _fail(f"{rid}: impractical.reasons must be a list of strings")
    for k in ("why", "cost", "built"):
        _text(v, k, f"{rid} impractical", required=False)


def _present(rec, key, where, required=True):
    """Text about what exists now. It may not say what is missing: that is a gap's job."""
    v = _text(rec, key, where, required)
    if v and STALE_RE.search(v):
        _fail(f"{where}: {key} says something is missing; record it as a gap, so a check can retire it")


def _partial(v, rid):
    """What is met, and the date the rest is planned for or TBD. What is missing, its
    reason, the resulting risk and the plan are in the gaps (SDR-CSO-FRR)."""
    if not isinstance(v, dict) or set(v) != PARTIAL_KEYS:
        _fail(f"{rid}: partial must be {{met, by}}")
    _present(v, "met", f"{rid} partial")
    if v["by"] != "TBD" and not _date(v["by"]):
        _fail(f"{rid}: partial.by must be a date (YYYY-MM-DD) or TBD")


def _date(v):
    try:
        return date.fromisoformat(v) if isinstance(v, str) and DATE_RE.match(v) else None
    except ValueError:
        return None


def _until(u, rid, applicable):
    kind = u.get("kind") if isinstance(u, dict) else None
    if kind not in GAP_KINDS:
        _fail(f"{rid}: a gap's until must name a kind from {list(GAP_KINDS)}")
    want = set(EVIDENCE_KEYS) | ({"recheck_by"} if kind in ("published", "run") else set())
    if kind == "published":
        want |= {"path"} | ({"equals"} if "equals" in u else {"at_least"})
    if set(u) != want:
        _fail(f"{rid}: a {kind} check must have exactly {sorted(want)}, not {sorted(u)}")
    _text(u, "ref", f"{rid} gap")
    if "recheck_by" in want and not _date(u["recheck_by"]):
        _fail(f"{rid}: recheck_by must be a date (YYYY-MM-DD)")
    if kind == "published":
        _text(u, "path", f"{rid} gap")
        if "at_least" in u and (type(u["at_least"]) is not int or u["at_least"] < 1):
            _fail(f"{rid}: at_least must be a whole number of 1 or more")
    # A reference that could never resolve would hide the day its item is built.
    ref = u["ref"]
    if (kind == "test" and not TEST_RE.match(ref)) or (kind == "step" and not STEP_RE.match(ref)) \
            or (kind in ("artifact", "published") and not re.match(r"^\.well-known/[A-Za-z0-9._-]+$", ref)) \
            or (kind == "rule" and ref != "*" and (ref not in applicable or ref == rid)) \
            or (kind == "ksi" and ref != "*") \
            or (kind == "method" and not re.match(r"^(opa|check):[a-z0-9_-]+$", ref)):
        _fail(f"{rid}: a gap names a {kind} no build could satisfy: {ref!r}")


def validate_gaps(items, rid, applicable, explain):
    """Shape of a record's gaps. `explain`: each needs its own risk and plan."""
    if not isinstance(items, list):
        _fail(f"{rid}: gaps must be a list")
    for g in items:
        if not isinstance(g, dict) or not {"missing", "until"} <= set(g) <= GAP_KEYS:
            _fail(f"{rid}: a gap must have missing and until, and may have reason, risk and plan")
        for k in ("missing", "reason", "risk", "plan"):
            _text(g, k, f"{rid} gap", required=k == "missing" or (explain and k in ("risk", "plan")))
        _until(g["until"], rid, applicable)


def validate(doc, applicable, where="data/frr-records.json"):
    """Structural checks. `applicable` is {rule ID: rule} from the corpus."""
    if not isinstance(doc, dict) or doc.get("schema") != "frr-records/3":
        _fail(f"{where} is not an frr-records/3 document")
    if set(doc) - TOP_KEYS:
        _fail(f"{where}: unknown top-level field(s) {sorted(set(doc) - TOP_KEYS)}")
    _text(doc, "basis", "basis")
    recs = doc.get("records")
    if not isinstance(recs, list):
        _fail(f"{where}: records must be a list")
    seen = set()
    for rec in recs:
        rid = rec.get("frr_id") if isinstance(rec, dict) else None
        if not isinstance(rid, str) or not rid:
            _fail(f"{where}: a record has no frr_id")
        if rid in seen:
            _fail(f"duplicate record for {rid}")
        seen.add(rid)
        if rid not in applicable:
            _fail(f"{rid} is not a rule that applies to a 20x Class C provider (extra record)")
        if set(rec) - RECORD_KEYS:
            _fail(f"{rid}: unknown field(s) {sorted(set(rec) - RECORD_KEYS)}")
        status = rec.get("status")
        if status not in STATUSES:
            _fail(f"{rid}: status {status!r} is not one of {list(STATUSES)}")
        for st, field in STATUS_FIELD.items():
            if field in rec and st != status:
                _fail(f"{rid}: {field} is for {st} records only")
        if status == "Implemented":
            _text(rec, "implementation", rid)
        _text(rec, "not_applicable", rid, required=False)
        _present(rec, "built", rid, required=False)
        if "impractical" in rec:
            _impractical(rec["impractical"], rid)
        if status == "Partially Implemented":
            _partial(rec.get("partial"), rid)
        if applicable[rid]["force"] == "MAY":
            _text(rec, "may_rationale", rid)
        elif "may_rationale" in rec:
            _fail(f"{rid}: may_rationale is for MAY rules only (Class C force is {applicable[rid]['force']})")
        evidence = rec.get("evidence", [])
        if not isinstance(evidence, list):
            _fail(f"{rid}: evidence must be a list")
        for ev in evidence:
            if not isinstance(ev, dict) or set(ev) != EVIDENCE_KEYS or ev.get("kind") not in EVIDENCE_KINDS \
                    or not isinstance(ev.get("ref"), str) or not ev["ref"]:
                _fail(f"{rid}: evidence {ev!r} must be {{kind: one of {list(EVIDENCE_KINDS)}, ref}}")
        if ("gaps" in rec) != (status in GAP_STATUSES):
            _fail(f"{rid}: {' and '.join(GAP_STATUSES)} records list their gaps, and no other record does")
        if "gaps" in rec:
            validate_gaps(rec["gaps"], rid, applicable, status == "Partially Implemented")
            if any(g["until"]["kind"] == "method" for g in rec["gaps"]):
                _fail(f"{rid}: a method check is for KSIs only")
        if "review" in rec:
            rev = rec["review"]
            if not isinstance(rev, dict) or set(rev) != REVIEW_KEYS or rev["proposed"] not in STATUSES or not _date(rev["on"]):
                _fail(f"{rid}: review must be {{proposed: a status, why, on: a date}}")
            _text(rev, "why", f"{rid} review")
        for k in ("proposal", "approval"):
            if k in rec:
                _signoff(rec[k], f"{rid} {k}")
        if "acceptance" in rec:
            acc = rec["acceptance"]
            if not isinstance(acc, dict) or set(acc) != ACCEPTANCE_KEYS or not DATE_RE.match(str(acc.get("review_by"))):
                _fail(f"{rid} acceptance must be {{by, on, review_by}}")
            _signoff({"by": acc["by"], "on": acc["on"]}, f"{rid} acceptance")
    missing = sorted(set(applicable) - seen)
    if missing:
        _fail(f"no record for {len(missing)} applicable rule(s): {', '.join(missing)}")
    return doc


def load(path=None, rules_dir=None):
    p = Path(path) if path else DEFAULT_PATH
    if not p.is_file():
        _fail(f"{p} not found")
    try:
        doc = json.loads(p.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        _fail(f"{p} is not valid JSON: {exc}")
    return validate(doc, _rules.applicable_provider_rules(rules_dir or _rules.RULES_DIR), str(p))


# --- facts and the claim decision ------------------------------------------------

def _step_anywhere(ref, repo=REPO):
    step = STEP_RE.match(ref).group(2)
    return any(step in _step_names(str(p)) for p in sorted((Path(repo) / ".github" / "workflows").glob("*.y*ml")))


MISSING = object()


def _at(doc, path):
    for key in path.split("."):
        if not isinstance(doc, dict) or key not in doc:
            return MISSING
        doc = doc[key]
    return doc


class Published:
    """The evidence a published check reads: the verified manifest of what is served now,
    and this build's copy of each artifact, which this record is published with."""

    def __init__(self, manifest, artifacts):
        self.served = {a.get("path") for a in (manifest or {}).get("artifacts") or []}
        self.artifacts = Path(artifacts)

    def shows(self, u):
        """True or False, or None when it cannot be read."""
        if not self.served:
            return None
        if u["ref"] not in self.served:
            return False
        try:
            value = _at(json.loads((self.artifacts / Path(u["ref"]).name).read_text()), u["path"])
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if value is MISSING:
            return False
        if "equals" in u:
            return type(value) is type(u["equals"]) and value == u["equals"]
        size = len(value) if isinstance(value, (list, dict)) else value
        return type(size) is int and size >= u["at_least"]


def gap_closed(u, resolve, statuses, rid=None, ksi_short=None, published=None, methods=()):
    """Whether what a gap waits for exists now: True, False, or None when this build cannot tell."""
    kind, ref = u["kind"], u["ref"]
    if kind == "rule":
        if ref == "*":
            return all(s in ("Implemented", "Not Applicable") for r, s in statuses.items() if r != rid)
        return statuses.get(ref) == "Implemented"
    if kind == "ksi":
        return None if ksi_short is None else not ksi_short
    if kind == "method":
        return ref in methods
    if kind == "published":
        return published.shows(u) if published else None
    if kind == "run":
        return None
    if kind == "step":
        return _step_anywhere(ref)
    return resolve(u) is None


def look_up(doc, resolve, ksi_short=None, published=None):
    """The records with each gap marked closed (True), open (False) or unknown (None)."""
    statuses = {r["frr_id"]: r["status"] for r in doc["records"]}
    return {**doc, "records": [
        {**r, "gaps": [{**g, "closed": gap_closed(g["until"], resolve, statuses, r["frr_id"], ksi_short, published)}
                       for g in r["gaps"]]} if "gaps" in r else r for r in doc["records"]]}


def facts(doc, resolve, ksi_short=None, ksis=None):
    """The claim policy's input: each record with its evidence resolved and its gaps
    looked up again, and each KSI's gaps beside the methods registered for it."""
    records = []
    for r in look_up(doc, resolve, ksi_short)["records"]:
        rec = {k: v for k, v in r.items() if k != "evidence"}
        rec["evidence"] = []
        for ev in r.get("evidence", []):
            why = resolve(ev)
            rec["evidence"].append({**ev, "resolves": why is None, "why": why or ""})
        records.append(rec)
    out = {"operator": OPERATOR, "records": records, "ksis": ksis or []}
    if ksi_short is not None:
        out["ksi_short"] = sorted(ksi_short)
    return out


def claims(doc, resolve, ksi_short=None, policy=POLICY, ksis=None):
    """[(rule or KSI ID, why)] for every record whose fields do not support its status,
    as decided by policies/compliance/claims.rego. `ksi_short` is the KSIs with
    fewer than two automated methods (the deploy supplies it; without it, an
    Implemented FRC-CSX-VVK is an unsupported claim). `ksis` is
    _ksi_methods.gap_facts(), so a KSI's gaps are held to the same checks."""
    deny = _triage.evaluate("data.compliance.claims.deny", facts(doc, resolve, ksi_short, ksis), policy=policy)
    if not isinstance(deny, list):
        _fail("the claim policy returned no decision")
    return sorted((d["frr_id"], d["why"]) for d in deny)


def overdue(doc, today=None):
    """[(rule ID, why)] for every gap whose recheck date has passed."""
    today = today or datetime.now(timezone.utc).date()
    return [(r["frr_id"], f"was to be rechecked by {g['until']['recheck_by']}: {g['missing']}")
            for r in doc["records"] for g in r.get("gaps", [])
            if "recheck_by" in g["until"] and _date(g["until"]["recheck_by"]) < today]


def summary(doc, applicable):
    """Counts the trust center and the SDR show: by status, and by status
    within each force (MUST, SHOULD, ...)."""
    by_status = Counter(r["status"] for r in doc["records"])
    by_force = {}
    for r in doc["records"]:
        by_force.setdefault(applicable[r["frr_id"]]["force"], Counter())[r["status"]] += 1
    reasons = Counter(x for r in doc["records"] if r["status"] == "Impractical"
                      for x in r.get("impractical", {}).get("reasons", []))
    unapproved = sum(1 for r in doc["records"]
                     if r["status"] in ("Impractical", "Not Applicable") and not r.get("approval"))
    return {"rules": len(doc["records"]),
            "by_status": {s: by_status.get(s, 0) for s in STATUSES},
            "impractical_reasons": {k: reasons[k] for k in sorted(reasons)},
            "awaiting_approval": unapproved,
            "by_force": {f: {s: c.get(s, 0) for s in STATUSES} for f, c in sorted(by_force.items())}}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Validate data/frr-records.json against the pinned FedRAMP rules.")
    ap.add_argument("--records", default=str(DEFAULT_PATH))
    ap.add_argument("--claims", action="store_true",
                    help="also fail on any record whose fields do not support its status (the deploy gate)")
    ap.add_argument("--ksi-short", default=None,
                    help="JSON list of KSIs with fewer than two automated methods (from the SDR build)")
    ap.add_argument("--overdue", action="store_true", help="fail on any record whose recheck date has passed")
    args = ap.parse_args(argv)
    doc = load(args.records)
    print(json.dumps(summary(doc, _rules.applicable_provider_rules()), indent=2))
    if args.claims:
        short = json.loads(Path(args.ksi_short).read_text()) if args.ksi_short else None
        import _ksi_methods  # it reads this module's gap checks, so it is imported late
        bad = claims(doc, resolver(), short, ksis=_ksi_methods.gap_facts(resolver()))
        if bad:
            for rid, why in bad:
                print(f"::error::{rid}: {why}")
            print(f"{len({rid for rid, _ in bad})} record(s) claim more than their fields "
                  "support; the deploy does not proceed.", file=sys.stderr)
            return 1
        print("Every record's status is supported by its fields.")
    if args.overdue:
        late = overdue(doc)
        for rid, why in late:
            print(f"::error::{rid} {why}. Recheck the record and update it.")
        print(f"Records past their recheck date: {len(late)}")
        return 1 if late else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
