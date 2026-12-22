#!/usr/bin/env python3
"""The governed freshness windows (REQ-PUB-2, REQ-GOV-1).

Each layer sets the maximum age of what it publishes under /.well-known/, in its
own register: infrastructure/schemas/freshness-system.json, freshness-package.json
and freshness-trust.json. The signed package manifest carries the system and
package registers whole (its `freshness` list), so the trust layer reads its own
register and the manifest, never a file of another layer.

This loader is the one Python reader of both forms. A caller names its sources,
register files or manifests, and the layers it expects from them:

    sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
    from _freshness import load_freshness_config
    cfg = load_freshness_config(manifest, trust_register)

The watchdog (infrastructure/evidence-sla-watchdog/logic.mjs) applies the same
rules in node; Terraform reads the registers with jsondecode(), so a missing
entry fails the plan.

It fails closed. A missing, unparseable or invalid source, or a layer that is
absent or given twice, stops the caller; there is no built-in default to fall
back to, which is what keeps the windows governed. Stdlib only, so every caller
stays standalone-runnable; the JSON schema beside the registers is enforced in
tests, and the checks below are the subset that matters at run time.

Part of the shared library in scripts/lib/, so it names no repository path.
"""

import hashlib
import json
import re
from pathlib import Path

LAYERS = ("system", "package", "trust")

# Artifacts a consumer reads a window for. Each must be listed when all three
# registers are read: a reader that silently found no window would have nothing
# to enforce.
REQUIRED = (
    ".well-known/vdr-report.json",
    ".well-known/ksi-signal-runtime.json",
    ".well-known/vdr-status.json",
    ".well-known/boundary-corroboration.json",
)

TOP_KEYS = {"$schema", "version", "layer", "description", "decided_by", "decided_on", "review_by", "rationale", "artifacts"}
ARTIFACT_KEYS = {"path", "purpose", "generator", "cadence", "max_age_hours", "timestamp", "signed", "signature", "published_by",
                 "markdown", "json_schema", "optional", "note", "certification_data"}
CADENCES = {"nightly", "runtime", "deploy", "operator"}
PUBLISHERS = {"deploy", "nightly", "runtime"}
SCHEMA_RE = re.compile(r"^schemas/[A-Za-z0-9][A-Za-z0-9._-]*\.schema\.json$")
PATH_RE = re.compile(r"^\.well-known/[A-Za-z0-9][A-Za-z0-9._-]*$")
# The code that writes an artifact: a script, an operator tool, the runtime Lambda, or a
# workflow whose own step writes it.
GENERATOR_RE = re.compile(r"^(scripts/(system|package|trust)/[A-Za-z0-9_-]+\.(py|sh)|tools/[a-z0-9-]+/[A-Za-z0-9_-]+\.py|infrastructure/lambda/[A-Za-z0-9_-]+\.js|\.github/workflows/[A-Za-z0-9_-]+\.yml)$")
FIELD_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_WINDOW_HOURS = 8760


def _fail(where, msg):
    raise SystemExit(f"::error::freshness config {where}: {msg} (fail-closed; the windows are governed, never defaulted)")


def _check_artifact(where, i, a):
    if not isinstance(a, dict):
        _fail(where, f"artifacts[{i}] is not an object")
    unknown = set(a) - ARTIFACT_KEYS
    missing = {"path", "purpose", "generator", "cadence", "max_age_hours", "timestamp", "signed", "published_by"} - set(a)
    if unknown or missing:
        _fail(where, f"artifacts[{i}] unknown keys {sorted(unknown)}, missing keys {sorted(missing)}")
    path = a["path"]
    if not isinstance(path, str) or not PATH_RE.match(path) or ".." in path:
        _fail(where, f"artifacts[{i}].path must be one object directly under .well-known/, got {path!r}")
    if "signature" in a and (not isinstance(a["signature"], str) or not PATH_RE.match(a["signature"]) or ".." in a["signature"]):
        _fail(where, f"{path}: signature must be one object directly under .well-known/")
    p = a["purpose"]
    if not isinstance(p, str) or not 20 <= len(p.strip()) <= 300 or "\n" in p:
        _fail(where, f"{path}: purpose must be one line of 20 to 300 characters saying what the artifact is")
    g = a["generator"]
    if not isinstance(g, str) or not GENERATOR_RE.match(g):
        _fail(where, f"{path}: generator must be a script, tool, Lambda or workflow path in this repository, got {g!r}")
    if a["cadence"] not in CADENCES:
        _fail(where, f"{path}: cadence must be one of {sorted(CADENCES)}")
    w = a["max_age_hours"]
    if isinstance(w, bool) or not isinstance(w, (int, float)) or not 0 < w <= MAX_WINDOW_HOURS:
        _fail(where, f"{path}: max_age_hours must be a number in (0, {MAX_WINDOW_HOURS}], got {w!r}")
    if not isinstance(a["signed"], bool):
        _fail(where, f"{path}: signed must be true or false")
    by = a["published_by"]
    if not isinstance(by, list) or not by or len(set(by)) != len(by) or not set(by) <= PUBLISHERS:
        _fail(where, f"{path}: published_by must be a non-empty list drawn from {sorted(PUBLISHERS)}")
    for flag in ("markdown", "optional", "certification_data"):
        if flag in a and not isinstance(a[flag], bool):
            _fail(where, f"{path}: {flag} must be true or false")
    if a.get("markdown") and not path.endswith(".json"):
        _fail(where, f"{path}: only a .json artifact has a .md rendering")
    if "json_schema" in a and (not isinstance(a["json_schema"], str) or not SCHEMA_RE.match(a["json_schema"])):
        _fail(where, f"{path}: json_schema must be schemas/<name>.schema.json")
    ts = a["timestamp"]
    ok = isinstance(ts, dict) and (
        (ts.get("source") == "last_modified" and set(ts) == {"source"})
        or (ts.get("source") == "json" and set(ts) == {"source", "field"}
            and isinstance(ts.get("field"), str) and FIELD_RE.match(ts["field"])))
    if not ok:
        _fail(where, f"{path}: timestamp must be {{source: json, field: a.b}} or {{source: last_modified}}, got {ts!r}")


def validate_freshness_config(cfg, where="(in memory)"):
    if not isinstance(cfg, dict):
        _fail(where, "not a JSON object")
    unknown = set(cfg) - TOP_KEYS
    if unknown:
        _fail(where, f"unknown keys {sorted(unknown)}")
    if cfg.get("layer") not in LAYERS:
        _fail(where, f"layer must be one of {list(LAYERS)}, got {cfg.get('layer')!r}")
    for key in ("version", "decided_by", "rationale"):
        if not isinstance(cfg.get(key), str) or not cfg[key].strip():
            _fail(where, f"{key} must be a non-empty string")
    for key in ("decided_on", "review_by"):
        if not isinstance(cfg.get(key), str) or not DATE_RE.match(cfg[key]):
            _fail(where, f"{key} must be an ISO date (YYYY-MM-DD)")
    arts = cfg.get("artifacts")
    if not isinstance(arts, list) or not arts:
        _fail(where, "artifacts must be a non-empty list")
    seen = set()
    for i, a in enumerate(arts):
        _check_artifact(where, i, a)
        if a["path"] in seen:
            _fail(where, f"{a['path']} is listed twice")
        seen.add(a["path"])


def _registers(path):
    """[(where, register, sha256, source)] in the file at `path`: the register itself, or each one a manifest carries."""
    p = Path(path)
    if not p.is_file():
        _fail(p, "not found")
    raw = p.read_bytes()
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        _fail(p, f"not valid JSON: {exc}")
    if not isinstance(doc, dict) or "freshness" not in doc:
        return [(p, doc, hashlib.sha256(raw).hexdigest(), None)]
    carried = doc["freshness"]
    if not isinstance(carried, list) or not carried:
        _fail(p, "freshness must be a non-empty list of registers")
    out = []
    for i, c in enumerate(carried):
        if (not isinstance(c, dict) or set(c) != {"source", "sha256", "register"} or not isinstance(c["source"], str)
                or not isinstance(c["sha256"], str) or not SHA_RE.match(c["sha256"])):
            _fail(p, f"freshness[{i}] must be {{source, sha256, register}}")
        out.append((f"{p} freshness[{i}]", c["register"], c["sha256"], c["source"]))
    return out


def load_freshness_config(*sources, layers=LAYERS):
    """Load and validate the registers in `sources`, which must hold exactly one register for each of `layers`.

    Returns `artifacts` (every listed artifact, each with the `layer` that owns it, in layer order), `windows`
    ({path: max_age_hours}), `registers` (each one's layer, version, sha256, source and decision), and a `version`
    and `sha256` for the set."""
    found = {}
    for path in sources:
        for where, reg, sha, source in _registers(path):
            validate_freshness_config(reg, where)
            if reg["layer"] in found:
                _fail(where, f"a second {reg['layer']} register")
            found[reg["layer"]] = (reg, sha, source)
    if set(found) != set(layers):
        _fail(", ".join(map(str, sources)) or "(none)", f"expected the registers of {list(layers)}, got {sorted(found)}")
    ordered = [found[name] for name in LAYERS if name in found]
    artifacts = [dict(a, layer=reg["layer"]) for reg, _, _ in ordered for a in reg["artifacts"]]
    windows = {a["path"]: a["max_age_hours"] for a in artifacts}
    where = ", ".join(map(str, sources))
    if len(windows) != len(artifacts):
        paths = [a["path"] for a in artifacts]
        _fail(where, f"listed in two registers: {sorted({p for p in paths if paths.count(p) > 1})}")
    absent = [p for p in REQUIRED if p not in windows] if set(layers) == set(LAYERS) else []
    if absent:
        _fail(where, f"required artifacts not listed: {absent}")
    return {
        "artifacts": artifacts,
        "windows": windows,
        "registers": [{"layer": reg["layer"], "version": reg["version"], "sha256": sha, "source": source,
                       "decided_by": reg["decided_by"], "decided_on": reg["decided_on"], "review_by": reg["review_by"]}
                      for reg, sha, source in ordered],
        "version": ", ".join(f"{reg['layer']} {reg['version']}" for reg, _, _ in ordered),
        "sha256": hashlib.sha256("".join(f"{reg['layer']} {sha}\n" for reg, sha, _ in ordered).encode()).hexdigest(),
    }


def carry(path, source):
    """The register at `path` as a manifest carries it; `source` is the path to cite for it."""
    p = Path(path)
    load_freshness_config(p, layers=(json.loads(p.read_text()).get("layer"),))
    raw = p.read_bytes()
    return {"source": source, "sha256": hashlib.sha256(raw).hexdigest(), "register": json.loads(raw)}


def artifact_for(cfg, name):
    """The listed artifact whose object name is `name` (a key, URL or file path
    ending in it), or None."""
    base = str(name).rstrip("/").rsplit("/", 1)[-1]
    return next((a for a in cfg["artifacts"] if a["path"] == f".well-known/{base}"), None)


def timestamp_of(artifact, raw, last_modified=None):
    """The ISO timestamp an artifact's age is measured from: the configured JSON
    field, or the object's last-modified time. None when it is absent."""
    ts = artifact["timestamp"]
    if ts["source"] == "last_modified":
        return last_modified
    node = json.loads(raw)
    for part in ts["field"].split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node if isinstance(node, str) and node else None
