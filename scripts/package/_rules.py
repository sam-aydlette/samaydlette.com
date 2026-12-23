"""FedRAMP rules as data (REQ-RUL-1, REQ-RUL-2).

Timeframes are read from FedRAMP's machine-readable Consolidated Rules, vendored
at a pinned commit under infrastructure/schemas/fedramp-rules/, never typed into
code. The file's sha256 is checked against SOURCES.json on every load, and a
missing or malformed rule fails closed: a build with no deadlines is worse than
no build.
"""

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parents[2] / "infrastructure" / "schemas" / "fedramp-rules"
RULES_FILE = "fedramp-consolidated-rules.json"
PROFILE = Path(__file__).resolve().parents[2] / "data" / "system-profile.json"

# FedRAMP's cell names → (likely exploitable, internet reachable). "nlev" applies
# whatever the reachability, so it fills both IRV and NIRV.
_CELLS = {"irv_lev": ((True, True),), "nirv_lev": ((True, False),), "nlev": ((False, True), (False, False))}


def _fail(msg):
    raise SystemExit(f"::error::FedRAMP rules: {msg} (fail-closed)")


def cert_class(profile=None):
    """The FedRAMP class the system profile targets (FRC-CSO-FCP), as the rules
    key it ("a".."d"). Anything but "Class A".."Class D" stops the build."""
    profile = profile or PROFILE
    try:
        value = json.loads(Path(profile).read_text()).get("fedramp_class")
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        _fail(f"cannot read fedramp_class from {profile}: {exc}")
    m = re.fullmatch(r"Class ([A-D])", value) if isinstance(value, str) else None
    if not m:
        _fail(f"fedramp_class {value!r} in {profile} is not Class A, B, C or D")
    return m.group(1).lower()


@lru_cache(maxsize=8)
def _load(rules_dir):
    d = Path(rules_dir)
    try:
        sources = json.loads((d / "SOURCES.json").read_text())
        raw = (d / RULES_FILE).read_bytes()
    except (OSError, json.JSONDecodeError) as exc:
        _fail(f"cannot read the vendored rules in {d}: {exc}")
    for key in ("commit", "version", "sha256", "repository"):
        if not isinstance(sources.get(key), str) or not sources[key]:
            _fail(f"SOURCES.json lacks {key}")
    if len(sources["commit"]) != 40:
        _fail("the pin must be a full 40-character commit SHA")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != sources["sha256"]:
        _fail(f"{RULES_FILE} sha256 {digest} does not match the pinned {sources['sha256']}")
    try:
        rules = json.loads(raw)
    except json.JSONDecodeError as exc:
        _fail(f"{RULES_FILE} is not valid JSON: {exc}")
    return rules, sources


def load_rules(rules_dir=RULES_DIR):
    """(rules, sources) after the hash check."""
    return _load(str(rules_dir))


def pin(rules_dir=RULES_DIR):
    """What the report publishes about the rules it used."""
    _, s = load_rules(rules_dir)
    return {"source": s["repository"], "path": s.get("path", RULES_FILE),
            "commit": s["commit"], "version": s["version"], "sha256": s["sha256"]}


def _rule(rules, family, rule_id):
    try:
        return rules["FRR"][family]["data"]["all"]["TFR"][rule_id]
    except (KeyError, TypeError):
        _fail(f"{rule_id} not found at FRR/{family}/data/all/TFR")


def _days(cell, where):
    if not isinstance(cell, dict) or cell.get("timeframe_type") != "days" \
            or not isinstance(cell.get("timeframe_num"), int) or cell["timeframe_num"] <= 0:
        _fail(f"{where} is not a positive number of days")
    return cell["timeframe_num"]


def class_timeframes(rules_dir=RULES_DIR, cls=None):
    """{(pain "N1".."N5", lev, irv): days} from VDR-TFR-PVR for the profile's
    class. N1 has no timeframe (mitigated during routine operations) and so no key."""
    cls = cls or cert_class()
    where = f"VDR-TFR-PVR Class {cls.upper()}"
    rules, _ = load_rules(rules_dir)
    pvr = _rule(rules, "VDR", "VDR-TFR-PVR")
    try:
        table = pvr["varies_by_class"][cls]["pain_timeframes"]
    except (KeyError, TypeError):
        _fail(f"{where} has no pain_timeframes")
    out = {}
    for n in ("1", "2", "3", "4", "5"):
        if n not in table:
            _fail(f"{where} has no N{n} row")
        row = table[n]
        if n == "1":
            if row:
                _fail(f"{where} N1 unexpectedly carries timeframes; review before trusting")
            continue
        if set(row) != set(_CELLS):
            _fail(f"{where} N{n} cells are {sorted(row)}, expected {sorted(_CELLS)}")
        for name, keys in _CELLS.items():
            days = _days(row[name], f"{where} N{n} {name}")
            for lev, irv in keys:
                out[(f"N{n}", lev, irv)] = days
    return out


def impact_levels(rules_dir=RULES_DIR, cls=None):
    """The impact scale VER-EVA-EPA defines, lowest first ("N0".."N5"). A fully
    mitigated finding takes the first (REQ-PAI-1). `cls` is accepted for the
    callers that pass it; the scale is the same for every class."""
    rules, _ = load_rules(rules_dir)
    try:
        bullets = rules["FRR"]["VER"]["data"]["all"]["EVA"]["VER-EVA-EPA"]["following_information_bullets"]
    except (KeyError, TypeError):
        _fail("VER-EVA-EPA has no impact scale")
    levels = sorted({m.group(1) for b in bullets if (m := re.match(r"\*\*(N[0-9])\*\*", str(b)))})
    if not levels:
        _fail("VER-EVA-EPA impact scale is empty")
    return levels


def _for_class(rule, cls):
    """A rule as it reads for one class. A class entry in varies_by_class
    overrides only the fields it names; the rest come from the rule itself."""
    return {**rule, **((rule.get("varies_by_class") or {}).get(cls) or {})}


def _class_or_flat(rule, rule_id, cls):
    cls = cls or cert_class()
    cell = _for_class(rule, cls)
    return _days(cell, f"{rule_id} Class {cls.upper()}")


def max_accepted_days(rules_dir=RULES_DIR, cls=None):
    """VER-TFR-MAV: days from evaluation after which an unremediated vulnerability is accepted."""
    rules, _ = load_rules(rules_dir)
    return _class_or_flat(_rule(rules, "VER", "VER-TFR-MAV"), "VER-TFR-MAV", cls)


def evaluation_days(rules_dir=RULES_DIR, cls=None):
    """VER-TFR-EVU: days from detection within which every vulnerability is evaluated."""
    rules, _ = load_rules(rules_dir)
    return _class_or_flat(_rule(rules, "VER", "VER-TFR-EVU"), "VER-TFR-EVU", cls)


def adaptive_notice_business_days(rules_dir=RULES_DIR):
    """SCN-ADP-NTF: business days after an adaptive change finishes within which notice is due."""
    rules, _ = load_rules(rules_dir)
    try:
        rule = rules["FRR"]["SCN"]["data"]["all"]["ADP"]["SCN-ADP-NTF"]
    except (KeyError, TypeError):
        _fail("SCN-ADP-NTF not found in the SCN family")
    n = rule.get("timeframe_num")
    if rule.get("timeframe_type") != "bizdays" or not isinstance(n, int) or n <= 0:
        _fail("SCN-ADP-NTF is not a positive number of business days")
    return n


def _incident_rule(rule_id, rules_dir):
    rules, _ = load_rules(rules_dir)
    try:
        return rules["FRR"]["IEC"]["data"]["all"]["CSO"][rule_id]
    except (KeyError, TypeError):
        _fail(f"{rule_id} not found at FRR/IEC/data/all/CSO")


def default_incident_rating(rules_dir=RULES_DIR):
    """IEC-CSO-DPR: the N-rating a FedRAMP Reportable Incident has until it is estimated."""
    m = re.search(r"\(PAIN\) of ([1-5])\b", _incident_rule("IEC-CSO-DPR", rules_dir).get("statement", ""))
    if not m:
        _fail("IEC-CSO-DPR no longer states a default rating")
    return int(m.group(1))


_EFFECTS = ("minimal", "narrow", "disruptive", "debilitating")
_AGENCIES = {"1 or more agencies": ("one", "several"), "1 agency": ("one",), "more than 1 agency": ("several",)}


def incident_rating_scale(rules_dir=RULES_DIR):
    """{(customer effect, "one"|"several" agencies): N-rating 1..5} from the
    IEC-CSO-EFI bullets. Every pair must be rated exactly once, or the text has
    changed shape and the scale is not trusted."""
    out = {}
    for b in _incident_rule("IEC-CSO-EFI", rules_dir).get("following_information_bullets") or []:
        m = re.fullmatch(r"\*\*N([1-5])\*\* for (.+)\.", str(b))
        clauses = re.findall(rf"likely ({'|'.join(_EFFECTS)}) customer effect on ({'|'.join(_AGENCIES)})",
                             m.group(2)) if m else []
        if not clauses:
            _fail(f"IEC-CSO-EFI bullet {b!r} is not in the expected form")
        for effect, text in clauses:
            for agencies in _AGENCIES[text]:
                if (effect, agencies) in out:
                    _fail(f"IEC-CSO-EFI rates a {effect} effect on {agencies} twice")
                out[(effect, agencies)] = int(m.group(1))
    if len(out) != 2 * len(_EFFECTS):
        _fail("IEC-CSO-EFI does not rate every customer effect for one and for several agencies")
    return out


# The certification this system builds toward: FedRAMP 20x, Program path, and
# the class data/system-profile.json names.
CERT_TYPE = "20x"
CERT_PATH = "Program"
_SCOPES = ("all", "20x")  # rule sections that can apply to a 20x certification


def _subset_applicability(family, scope, subset):
    """A subset's applicability block. Subsets of the 20x section are described
    in info["20x"].subsets where the family has one (CPO, FRC, IVV, SDR), and
    otherwise, like the cross-program section's, in info.subsets (VDR)."""
    info = family.get("info") or {}
    sections = [(info.get(scope) or {}).get("subsets")] if scope != "all" else []
    for where in [*sections, info.get("subsets")]:
        app = ((where or {}).get(subset) or {}).get("applicability")
        if isinstance(app, dict):
            return app
    return None


def applicable_provider_rules(rules_dir=RULES_DIR, cls=None):
    """{rule ID: {"family", "name", "statement", "force"}} for every FedRAMP rule
    a provider must address for a 20x Program certification in the profile's
    class (SDR-CSO-FRR, FRC-CSO-FCP).

    Applicability is read from the corpus's own subset metadata (types, paths,
    classes, affects) and a rule's per-class `applicable` flag, never from a
    list kept here, so a re-pinned corpus that adds or retires a rule changes
    the set. A subset in a 20x-relevant section
    with no applicability block fails closed: it can't be decided either way."""
    cls = cls or cert_class()
    rules, _ = load_rules(rules_dir)
    frr = rules.get("FRR")
    if not isinstance(frr, dict) or not frr:
        _fail("no FRR section")
    out = {}
    for fam_id, family in sorted(frr.items()):
        for scope in _SCOPES:
            for subset, members in sorted(((family.get("data") or {}).get(scope) or {}).items()):
                app = _subset_applicability(family, scope, subset)
                if app is None:
                    _fail(f"FRR/{fam_id}/{scope}/{subset} has no applicability metadata")
                in_subset = (CERT_TYPE in app.get("types", []) and CERT_PATH in app.get("paths", [])
                             and cls.upper() in app.get("classes", [])
                             and "Providers" in app.get("affects", []))
                for rid, rule in members.items():
                    if "Providers" not in (rule.get("affects") or []):
                        continue
                    cell = _for_class(rule, cls)
                    # A class entry's `applicable` overrides subset membership.
                    if cell.get("applicable", in_subset) is not True:
                        continue
                    force, statement = cell.get("force"), cell.get("statement")
                    if not isinstance(force, str) or not isinstance(statement, str):
                        _fail(f"{rid} has no Class {cls.upper()} statement and force")
                    if rid in out:
                        _fail(f"{rid} appears twice in the corpus")
                    out[rid] = {"family": fam_id, "subset": subset, "name": rule.get("name", ""),
                                "statement": statement, "force": force}
    if not out:
        _fail("no provider rules apply; the applicability metadata has changed shape")
    return out
