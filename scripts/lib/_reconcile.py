"""What the three reconciliation gates share: loaders, ARN normalization, governed modes and the hand-off between them.

Reconciliation runs in three gates, one per layer (SCN-2026-070, phase 6), and each invariant keeps its letter:

- scripts/system/reconcile-system.py: (a) live AWS against the collected inventory, (i) live classification tags;
- scripts/package/reconcile-package.py: (a) the signal carries the collected inventory, (b), (c), (d) for the FedRAMP files,
  (e), (h), (j);
- scripts/trust/reconcile-trust.py: (d) for the Trust Center page, (f), (l), and the published report.

A gate that passes writes a hand-off: which invariants held and which it deferred. The next gate carries it forward,
so the published report (written by the trust gate) lists every invariant, and is written only when all three passed.
The package's hand-off also carries the governed mode of every reconciliation check, so the trust gate reads no
register of another layer.
A gate that fails writes nothing.
"""

import json
import re
import sys
from pathlib import Path

import _gates
import _redact

HANDOFF_SCHEMA = "reconcile-handoff/1"

# The invariants, in report order. (g) and (k) are retired and their letters are not reused: (g) held two copies of
# the POA&M in parity, and the POA&M was replaced by one decision register (data/system/decisions.json); (k) bound a
# bundle this site no longer publishes.
INVARIANT_TITLES = {
    "a": "Every live in-boundary resource is in the inventory",
    "b": "Every component a VDR finding names is in the inventory",
    "c": "Every suppressed scanner finding is categorized consistently",
    "d": "One identical impact level everywhere",
    "e": "Every artifact is built from one inventory",
    "f": "Staged artifacts carry this build's commit",
    "h": "Every VDR finding resolves to an in-force decision record",
    "i": "Live resource tags match the inventory's classification",
    "j": "Every decision reference resolves",
    "l": "The boundary map describes exactly this build's inventory",
}


def load_json(path):
    return json.loads(Path(path).read_text())


def normalize_impact(value):
    """Lowercase impact token. A FedRAMP 20x class ("Class C") is an assurance level, not an impact level, so it is
    left as it is and never matches one."""
    if not value:
        return None
    v = str(value).strip().lower()
    v = v.replace("fips-199-", "")
    return v


def arn_key(arn):
    """Normalize an ARN for comparison.

    The only real disagreement between the forms Terraform records and the forms
    the AWS APIs return is a trailing ':*' wildcard on log-group ARNs, so
    stripping it is the whole normalization. Comparison on this key is EXACT.

    It used to be a prefix match ("h.startswith(a) or a.startswith(h)"), which was
    redundant with this rstrip and unsound: any live resource whose ARN extended an
    inventoried one passed the deny-by-default completeness sweep. A live,
    un-inventoried '<prefix>-logs-archive' bucket was silently accepted whenever
    '<prefix>-logs' was in the inventory. See test_a_completeness_rejects_arn_that
    _extends_an_inventoried_one.

    The published inventory carries ACCOUNT in place of the account ID
    (scripts/lib/_redact.py), so both sides are redacted the same way first. Every
    live ARN is read with this account's credentials, so the comparison stays
    exact for everything but the twelve digits both sides share.
    """
    return _redact.redact_text(arn or "").rstrip(":*")


def inventory_native_ids(inventory):
    """All native_ids (ARNs/ids) present in an inventory: the collected components or the signal."""
    ids = set()
    for c in inventory.get("components", []):
        nid = c.get("native_id")
        if nid:
            ids.add(nid)
    return ids


def inventory_component_ids(inventory):
    return {c.get("component_id") for c in inventory.get("components", []) if c.get("component_id")}


def governed(violations, gates):
    """The violations that stop the run. Each names its invariant, "(x) ..."; its check's governed mode decides
    whether it stops the run, and one that does not is recorded as an event. An unattributable violation always
    stops the run."""
    hard = []
    for v in violations:
        m = re.match(r"\(([a-z])\)", v)
        check = f"reconcile.{m.group(1)}" if m else None
        if check in _gates.CHECKS and not _gates.blocks(gates, check):
            _gates.record_event(gates, check, v)
        else:
            hard.append(v)
    return hard


def fail(violations):
    print(f"RECONCILIATION FAILED — {len(violations)} violation(s):", file=sys.stderr)
    for v in violations:
        print(f"  ✗ {v}", file=sys.stderr)
    return 1


def read_handoff(path, layer):
    """The hand-off an earlier gate wrote when it passed. Missing or malformed fails closed."""
    try:
        doc = load_json(path)
    except (OSError, ValueError) as e:
        sys.exit(f"::error::reconcile: no {layer} reconciliation hand-off at {path} ({e}); "
                 f"run scripts/reconcile-{layer}.py first (fail-closed)")
    if doc.get("schema") != HANDOFF_SCHEMA or doc.get("layer") != layer:
        sys.exit(f"::error::reconcile: {path} is not a {layer} reconciliation hand-off (fail-closed)")
    return doc


def handed_modes(doc, path, letters):
    """The gate modes a hand-off carries, as `governed` reads them. They come from a register the earlier gate
    loaded and validated; a check this gate enforces that has no valid mode here fails closed."""
    modes = doc.get("modes")
    if not isinstance(modes, dict):
        sys.exit(f"::error::reconcile: {path} carries no gate modes (fail-closed)")
    for check in [f"reconcile.{x}" for x in letters]:
        e = modes.get(check)
        if not isinstance(e, dict) or e.get("mode") not in _gates.MODES or e.get("gate") != _gates.CHECKS[check]:
            sys.exit(f"::error::reconcile: {path} has no valid mode for {check} (fail-closed)")
    return {"checks": modes}


def write_handoff(path, layer, held, deferred, earlier=None, gates=None):
    """Record what this gate (and the gates before it) established, and the reconciliation checks' modes from
    `gates` when the next gate needs them. Written only when the gate passed."""
    held, deferred = set(held), set(deferred)
    if earlier:
        held |= set(earlier["held"])
        deferred |= set(earlier["deferred"])
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = {"schema": HANDOFF_SCHEMA, "layer": layer, "held": sorted(held), "deferred": sorted(deferred)}
    if gates:
        doc["modes"] = {c: {"gate": e["gate"], "mode": e["mode"]} for c, e in sorted(gates["checks"].items())
                        if c.startswith("reconcile.")}
    p.write_text(json.dumps(doc, indent=2) + "\n")
