#!/usr/bin/env python3
"""The governed gate-mode register (REQ-GAT-1, REQ-GAT-4, T53).

infrastructure/schemas/gate-modes.json records, for every check that implements
one of the method's gates G1-G7, the mode it runs in and the decision behind
that mode. Each gate script asks this module for its mode instead of carrying
one in code. The register also lists the pipeline's other gates (gate
"pipeline"), which always block and do not read a mode:

    block               a failure stops the build or the publication
    detect-and-recover  a failure is published, queued for a person and given a
                        recovery clock, and the run continues

The method's default for every gate is `block`. A different mode is a
deviation, so it needs a reason and a review date that has not passed. Every
entry, default or not, carries who decided it and when.

The loader fails closed. The build stops on a missing or unparseable file, an
entry without its decision fields, a non-default mode with no reason or a
lapsed review date, a check this module does not know, or a known check with no
entry. A mode cannot change without a decision record (T53), and a new check
cannot ship without a mode.

Stdlib only, and part of the shared library in scripts/lib/: it names no
repository path. The caller passes the register (each layer names the one it
reads), and puts scripts/lib/ on sys.path:

    sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
    import _gates
    _gates.load_gate_modes(default=REPO / "infrastructure" / "schemas" / "gate-modes.json")
"""

import hashlib
import json
import os
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import _redact

BLOCK = "block"
DETECT_AND_RECOVER = "detect-and-recover"
MODES = (BLOCK, DETECT_AND_RECOVER)
GATES = ("G1", "G2", "G3", "G4", "G5", "G6", "G7")
# A pipeline gate is not one of the method's gates G1-G7. Its script does not
# read a mode, so its entry must say block: the register cannot promise a mode
# the code does not have.
PIPELINE = "pipeline"

# Where a check runs: on a pull request, in the deploy before or after
# `terraform apply` or just before it publishes, or in the unattended nightly.
# tests/system/test_gate_modes.py checks each entry's stages against the workflows.
STAGES = ("pr", "pre-apply", "post-apply", "pre-publish", "nightly")
# Who a failure is routed to: a role from docs/governance/domains.json (the
# tests check it is one). A known-bad input the check must reject: a path under
# tests/<layer>/fixtures/, run by tests/system/test_gate_modes.py. A reconcile fixture is an
# overlay: the files that differ from tests/system/fixtures/clean/.
OWNER_RE = re.compile(r"^role:[a-z0-9]+(-[a-z0-9]+)*$")
FIXTURE_RE = re.compile(r"^tests/(?:system|package|trust)/fixtures/[A-Za-z0-9_./-]+$")
# The script `make gates STAGE=<stage>` (scripts/system/run-gates.sh stage) runs for a
# check, from infrastructure/, where the workflows gather gate inputs. Only a
# script under scripts/ with at most one lowercase subcommand, so the register
# cannot carry a shell command.
RUN_RE = re.compile(r"^scripts/(system|package|trust)/[a-z0-9_-]+\.(py|sh)( [a-z]+)?$")

# Every check a gate script consults, with the gate it implements. A check here
# with no entry in the register, or an entry for a check not here, fails the load.
CHECKS = {
    "vdr.kev": "G1",
    "preapply.kev": "G1",
    "vdr.top-impact-lev-irv": "G2",
    "vdr.past-deadline": "G3",
    "vuln-gate.unhandled": "G3",
    "runtime-divergence.diverged": "G4",
    "reconcile.a": "G4",
    "reconcile.b": "G5",
    "reconcile.c": "G5",
    "reconcile.d": "G5",
    "reconcile.h": "G5",
    "reconcile.i": "G5",
    "reconcile.j": "G5",
    "reconcile.e": "G6",
    "reconcile.f": "G6",
    "reconcile.l": "G6",
    "reconcile.i.unreadable": "G7",
    "runtime-divergence.observer-fault": "G7",
    "detection.zap.missing": "G7",
    "detection.zap.stale": "G7",
    "detection.kev": "G7",
    "detection.epss": "G7",
    "detection.grype": "G7",
    "detection.dependabot": "G7",
    "detection.previous-vdr": "G7",
    "detection.checkov": "G7",
    "detection.inspector": "G7",
    "detection.access-analyzer": "G7",
    "detection.security-hub": "G7",
    "detection.guardduty": "G7",
    "opa.plan": PIPELINE,
    "policy.annotations": PIPELINE,
    "policy.wasm-safe": PIPELINE,
    "exceptions.register": PIPELINE,
    "scn.tag": PIPELINE,
    "records.agree": PIPELINE,
    "inventory.signal": PIPELINE,
    "frr.claims": PIPELINE,
    "redaction.published": PIPELINE,
    "fedramp-id.published": PIPELINE,
    "freshness.published": PIPELINE,
    "pages.hash": PIPELINE,
    "github.settings": PIPELINE,
    "scg.compare": PIPELINE,
    "a11y.rendered": PIPELINE,
}

TOP_KEYS = {"$schema", "version", "description", "method_reference", "checks"}
ENTRY_KEYS = {"check", "gate", "mode", "method_default", "reason", "decided_by", "decided_on", "review_by",
              "stages", "owner", "fixture", "run", "reported_by"}
REQUIRED_ENTRY_KEYS = ENTRY_KEYS - {"reason", "run", "reported_by"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Set by the workflows. When present, every detect-and-recover event is appended
# here as one JSON line, and the nightly status beacon publishes them.
EVENTS_ENV = "GATE_EVENTS_FILE"

# An event's detail can carry scanner, AWS or signal text and is printed into a
# GitHub Actions log, which parses `::` commands: strip line breaks and `::`.
_SANITIZE = str.maketrans({"\r": " ", "\n": " ", "\x00": ""})


def _clean(text, limit=500):
    # Events are published (vdr-status.json, the trust center), and a failed AWS
    # call's text names the account: redact it here, at the source.
    return _redact.redact_text(str(text).translate(_SANITIZE).replace("::", ":"))[:limit]


def _fail(where, msg):
    raise SystemExit(f"::error::gate-mode register {where}: {msg} (fail-closed; a gate's mode is a decision record, REQ-GAT-4)")


def _date(where, check, key, value):
    if not isinstance(value, str) or not DATE_RE.match(value):
        _fail(where, f"{check}: {key} must be an ISO date (YYYY-MM-DD), got {value!r}")
    try:
        return date.fromisoformat(value)
    except ValueError:
        _fail(where, f"{check}: {key} is not a real date: {value!r}")


def validate_gate_modes(cfg, where="(in memory)", today=None):
    today = today or datetime.now(timezone.utc).date()
    if not isinstance(cfg, dict):
        _fail(where, "not a JSON object")
    unknown = set(cfg) - TOP_KEYS
    if unknown:
        _fail(where, f"unknown keys {sorted(unknown)}")
    if not isinstance(cfg.get("version"), str) or not cfg["version"].strip():
        _fail(where, "version must be a non-empty string")
    entries = cfg.get("checks")
    if not isinstance(entries, list) or not entries:
        _fail(where, "checks must be a non-empty list")
    seen = {}
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            _fail(where, f"checks[{i}] is not an object")
        name = e.get("check", f"checks[{i}]")
        unknown, missing = set(e) - ENTRY_KEYS, REQUIRED_ENTRY_KEYS - set(e)
        if unknown or missing:
            _fail(where, f"{name}: unknown keys {sorted(unknown)}, missing keys {sorted(missing)}")
        if name not in CHECKS:
            _fail(where, f"{name} is not a check any gate implements")
        if name in seen:
            _fail(where, f"{name} is listed twice")
        if e["gate"] != CHECKS[name]:
            _fail(where, f"{name} implements {CHECKS[name]}, not {e['gate']!r}")
        for key in ("mode", "method_default"):
            if e[key] not in MODES:
                _fail(where, f"{name}: {key} must be one of {list(MODES)}, got {e[key]!r}")
        if e["method_default"] != BLOCK:
            _fail(where, f"{name}: the method's default for every gate is block")
        if e["gate"] == PIPELINE and e["mode"] != BLOCK:
            _fail(where, f"{name}: a pipeline gate does not read its mode and always blocks; its mode must be block")
        stages = e["stages"]
        if (not isinstance(stages, list) or not stages or len(set(map(str, stages))) != len(stages)
                or any(x not in STAGES for x in stages)):
            _fail(where, f"{name}: stages must be a non-empty list of distinct values from {list(STAGES)}")
        if not isinstance(e["owner"], str) or not OWNER_RE.fullmatch(e["owner"]):
            _fail(where, f"{name}: owner must be a governance role (role:<name>)")
        fx = e["fixture"]
        if not isinstance(fx, str) or not FIXTURE_RE.fullmatch(fx) or ".." in fx.split("/"):
            _fail(where, f"{name}: fixture must be a path under tests/<layer>/fixtures/")
        if "run" in e and (not isinstance(e["run"], str) or not RUN_RE.fullmatch(e["run"])):
            _fail(where, f"{name}: run must be a script under scripts/ (scripts/<name>.py|sh [subcommand])")
        if "reported_by" in e:
            if "run" in e:
                _fail(where, f"{name}: a check has a run script or is reported_by another, not both")
            if not isinstance(e["reported_by"], str) or not RUN_RE.fullmatch(e["reported_by"]):
                _fail(where, f"{name}: reported_by must be a script under scripts/ (scripts/<name>.py|sh [subcommand])")
        if not isinstance(e["decided_by"], str) or not e["decided_by"].strip():
            _fail(where, f"{name}: decided_by must name who decided the mode")
        _date(where, name, "decided_on", e["decided_on"])
        review_by = _date(where, name, "review_by", e["review_by"])
        if e["mode"] != e["method_default"]:
            if not isinstance(e.get("reason"), str) or not e["reason"].strip():
                _fail(where, f"{name}: mode {e['mode']} differs from the method default with no reason")
            if review_by < today:
                _fail(where, f"{name}: the decision to run in {e['mode']} lapsed on {e['review_by']}; "
                             "renew it or return the check to block")
        seen[name] = e
    absent = sorted(set(CHECKS) - set(seen))
    if absent:
        _fail(where, f"checks with no recorded mode: {absent}")
    return seen


def _override():
    """GATE_MODES_FILE points the loader at another register, for tests only. In
    CI the committed register is always used: a mode cannot be changed by an
    environment variable that bypasses the reviewed decision record."""
    p = os.environ.get("GATE_MODES_FILE")
    if p and os.environ.get("GITHUB_ACTIONS") == "true":
        _fail(p, "GATE_MODES_FILE is not honored in CI; change the committed register instead")
    return p


def load_gate_modes(path=None, today=None, default=None):
    """Load and validate the register. Returns {version, sha256, checks: {check: entry}}.

    `path` is an explicit register; otherwise GATE_MODES_FILE (tests only), then
    `default`, the caller's committed register."""
    p = path or _override() or default
    if p is None:
        _fail("(none)", "no register given")
    p = Path(p)
    if not p.is_file():
        _fail(p, "not found")
    raw = p.read_bytes()
    try:
        cfg = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        _fail(p, f"not valid JSON: {exc}")
    checks = validate_gate_modes(cfg, p, today)
    return {"version": cfg["version"], "sha256": hashlib.sha256(raw).hexdigest(), "checks": checks}


def mode_of(register, check):
    if check not in register["checks"]:
        raise SystemExit(f"::error::gate-mode register has no entry for {check}")
    return register["checks"][check]["mode"]


def blocks(register, check):
    return mode_of(register, check) == BLOCK


def record_event(register, check, detail, now=None):
    """A detect-and-recover check failed: say so in the log and, when the
    workflow asks for it, append the event for the status beacon to publish."""
    entry = register["checks"][check]
    event = {"check": check, "gate": entry["gate"], "mode": entry["mode"],
             "detail": _clean(detail),
             "at": (now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat()}
    print(f"::warning::{entry['gate']} {check} ({entry['mode']}): {event['detail']}", file=sys.stderr)
    path = os.environ.get(EVENTS_ENV)
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")
    return event


def published_view(register):
    """What an output records about the modes it ran under."""
    return {"version": register["version"], "sha256": register["sha256"],
            "checks": [{k: e[k] for k in ("check", "gate", "mode", "method_default", "review_by")}
                       for e in sorted(register["checks"].values(), key=lambda x: (x["gate"], x["check"]))
                       if e["gate"] in GATES]}


def stage_runs(register, stage):
    """(scripts to run, checks not on the runner yet, checks covered by pr) for a
    stage, in register order.

    A check runs as often as its context needs, and no more. A check listed for
    both pr and pre-apply runs in the jobs the deploy job needs, which run on
    every pull request and again on the same commit before the deploy. So at
    pre-apply it is covered, not run a second time. A check reported_by another
    script runs inside that script's own step, so the runner does not run it."""
    if stage not in STAGES:
        raise SystemExit(f"::error::unknown stage {stage!r}; one of {list(STAGES)}")
    runs, missing, covered = [], [], []
    for name, e in register["checks"].items():
        if stage not in e["stages"]:
            continue
        if stage == "pre-apply" and "pr" in e["stages"]:
            covered.append(name)
        elif "reported_by" in e:
            continue
        elif "run" not in e:
            missing.append(name)
        elif e["run"] not in runs:
            runs.append(e["run"])
    return runs, missing, covered


def read_events(path):
    """Events a run recorded, for the status beacon. Missing file: none."""
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            ev = json.loads(line)
            if isinstance(ev, dict) and ev.get("check") in CHECKS:
                out.append({"check": ev["check"], "gate": CHECKS[ev["check"]], "mode": _clean(ev.get("mode"), 40),
                            "detail": _clean(ev.get("detail", "")), "at": _clean(ev.get("at"), 40)})
    return out


def stage_results(register, stage, path):
    """Each check the register lists for a stage, with its owner and its result
    this run: pass or fail from the runner's results file (GATE_RESULTS_FILE,
    written by scripts/system/run-gates.sh), "not run" when its run script did not
    report, or "not on the runner" when it has none. A check reported_by another
    script takes that script's result. A run that reported twice
    counts its last result."""
    if stage not in STAGES:
        raise SystemExit(f"::error::unknown stage {stage!r}; one of {list(STAGES)}")
    reported = {}
    p = Path(path)
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if isinstance(r, dict) and r.get("result") in ("pass", "fail") and isinstance(r.get("run"), str):
                reported[r["run"]] = r["result"]
    out = []
    for name, e in register["checks"].items():
        if stage not in e["stages"]:
            continue
        source = e.get("run") or e.get("reported_by")
        result = "not on the runner" if source is None else reported.get(source, "not run")
        out.append({"check": name, "gate": e["gate"], "owner": e["owner"], "result": result})
    return out


if __name__ == "__main__":
    # `python3 scripts/lib/_gates.py REGISTER` validates the register;
    # `... REGISTER stage STAGE` lists the scripts that stage runs;
    # `... REGISTER status EVENTS [RESULTS STAGE]` prints {gates, gate_events,
    # gate_results} for the nightly status beacon.
    if len(sys.argv) < 2:
        _fail("(none)", "usage: _gates.py REGISTER [stage STAGE | status EVENTS [RESULTS STAGE]]")
    reg = load_gate_modes(default=sys.argv.pop(1))
    if len(sys.argv) == 3 and sys.argv[1] == "stage":
        # For scripts/system/run-gates.sh: the scripts to run, one per line; the rest to stderr.
        runs, missing, covered = stage_runs(reg, sys.argv[2])
        if covered:
            print(f"covered by the pr stage on this commit ({sys.argv[2]}): {', '.join(covered)}", file=sys.stderr)
        if missing:
            print(f"not on the runner yet ({sys.argv[2]}): {', '.join(missing)}", file=sys.stderr)
        print("\n".join(runs))
    elif len(sys.argv) in (3, 5) and sys.argv[1] == "status":
        print(json.dumps({"gates": {"version": reg["version"], "sha256": reg["sha256"]},
                          "gate_events": read_events(sys.argv[2]),
                          "gate_results": stage_results(reg, sys.argv[4], sys.argv[3]) if len(sys.argv) == 5 else None}))
    else:
        print(f"gate-mode register {reg['version']}: {len(reg['checks'])} checks, sha256 {reg['sha256'][:12]}")
