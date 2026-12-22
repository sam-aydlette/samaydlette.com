"""Every tracked file belongs to one layer, and data flows one way: system -> package -> trust.

layers.json maps each tracked file, by glob, to exactly one layer:

- system: the site, apps, infrastructure, controls, scanners, gates on the system's own state and the decision register;
- package: the FedRAMP files, where the system and the trust center meet;
- trust: signing, publishing, the Trust Center, freshness checks on published evidence and independent corroboration.

A file in one layer may refer only to files in the layers it reads (`reads` in layers.json). The check covers code
(`scan_paths`): a repository path, a script or register named by its file name, a `build/<layer>/` or
`website/.well-known/` path, or a helper imported from scripts/. Comments and docstrings don't count.

Shared code lives in one library (`library` in layers.json, scripts/lib/). Any layer may import it, and it may refer
to nothing outside itself: it names no repository path, does not use `__file__` to find one, and reads only what its
caller passes in. So sharing code couples no layer to another.

Files that hold more than one layer today are listed under `transitional`, each with the phase of the restructure
that removes the need for it, or "permanent" with who accepted it. An entry tolerates references from its file ("from") or to it ("to"). The list only
shrinks: an entry that no longer tolerates anything fails the test, so it is removed when its phase lands.
"""

import io
import json
import os
import re
import subprocess
import tokenize
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LAYERS = REPO / "layers.json"

# Untracked output paths and the layer that owns them.
OUTPUT_PREFIXES = {"build/system/": "system", "build/package/": "package", "website/.well-known/": "trust"}
# Directories whose files may be named by file name alone (a register or script is often joined onto a directory).
BASENAME_DIRS = ("scripts/", "data/", "infrastructure/schemas/", "docs/boundary/", "policies/")
TOKEN = re.compile(r"[\w.\-/]+")
JOIN = re.compile(r"""(["'])([\w.\-/]+)\1\s*/\s*(["'])([\w.\-/]+)\3""")
IMPORT = re.compile(r"^\s*(?:from\s+(_\w+)\s+import|import\s+(_\w+))", re.M)


def glob_regex(pattern):
    """A glob as a regex over repository paths: ** crosses directories, * and ? do not."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


LIBRARY = "library"


def library_entry(config):
    lib = config.get("library")
    return {"glob": lib["glob"], "layer": LIBRARY} if lib else None


def assign(config, paths):
    """({path: entry}, [problems]): every path must match exactly one glob (the library's counts as one)."""
    entries = config["files"] + ([library_entry(config)] if config.get("library") else [])
    rules = [(glob_regex(e["glob"]), e) for e in entries]
    owner, problems = {}, []
    for p in paths:
        hits = [e for rx, e in rules if rx.match(p)]
        if len(hits) != 1:
            problems.append(f"{p}: matches {len(hits)} globs {[e['glob'] for e in hits]}")
        else:
            owner[p] = hits[0]
    return owner, problems


def code_text(path, text):
    """The text of a file without its comments and docstrings."""
    if path.endswith(".py"):
        try:
            toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError):
            return text
        keep, prev = [], tokenize.NEWLINE
        for t in toks:
            if t.type == tokenize.COMMENT:
                continue
            if t.type == tokenize.STRING and prev in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
                prev = t.type
                continue  # a string on its own line: a docstring
            if t.type not in (tokenize.NL, tokenize.COMMENT):
                prev = t.type
            if t.type == tokenize.NEWLINE:
                prev = tokenize.NEWLINE
            keep.append(t.string if t.type != tokenize.NEWLINE else "\n")
        return " ".join(keep)
    if path.endswith((".sh", ".yml", ".yaml", ".toml")) or "/" not in path:
        return "\n".join(re.sub(r"(^|\s)#.*", "", line) for line in text.splitlines())
    if path.endswith((".js", ".mjs")):
        return re.sub(r"/\*.*?\*/|(^|\s)//[^\n]*", "", text, flags=re.S)
    return text


def references(path, text, tracked, basenames):
    """The tracked files and output prefixes a code file refers to."""
    body = code_text(path, text)
    while True:  # "data" / "decisions.json" -> "data/decisions.json"
        joined = JOIN.sub(lambda m: f'"{m.group(2)}/{m.group(4)}"', body)
        if joined == body:
            break
        body = joined
    base = os.path.dirname(path)
    found = set()
    for tok in set(TOKEN.findall(body)):
        tok = tok.rstrip(".")
        for prefix in OUTPUT_PREFIXES:
            if prefix in tok + "/":
                found.add(prefix)
        for cand in (tok, os.path.join(base, tok), os.path.join("infrastructure", tok)):
            norm = os.path.normpath(cand)
            if norm in tracked and norm != path:
                found.add(norm)
                break
        else:
            if tok in basenames and basenames[tok] != path:
                found.add(basenames[tok])
    if path.endswith(".py"):
        for m in IMPORT.finditer(body):
            name = m.group(1) or m.group(2)
            for mod in (f"scripts/{d}/{name}.py" for d in ("system", "package", "trust", "lib")):
                if mod in tracked and mod != path:
                    found.add(mod)
    return found


def violations(config, owner, texts):
    """[(from, to, from_layer, to_layer)] for every reference outside the layers a file reads.

    Every layer may refer to the library; the library may refer only to itself."""
    tracked = set(owner)
    names = {}
    for p in tracked:
        if p.startswith(BASENAME_DIRS):
            names.setdefault(os.path.basename(p), []).append(p)
    basenames = {n: ps[0] for n, ps in names.items() if len(ps) == 1 and "." in n}
    scan = [glob_regex(g) for g in config["scan_paths"]]
    out = []
    for p, text in texts.items():
        if not any(rx.match(p) for rx in scan):
            continue
        src = owner[p]["layer"]
        for ref in sorted(references(p, text, tracked, basenames)):
            dst = OUTPUT_PREFIXES.get(ref) or owner[ref]["layer"]
            allowed = dst == LIBRARY if src == LIBRARY else (dst == LIBRARY or dst in config["reads"][src])
            if not allowed:
                out.append((p, ref, src, dst))
    return out


def tolerated(config, edges):
    """(edges no transitional entry covers, entries that cover nothing)."""
    entries = config.get("transitional", [])
    used, left = set(), []
    for edge in edges:
        hit = [i for i, e in enumerate(entries)
               if (e["direction"] == "from" and e["path"] == edge[0]) or (e["direction"] == "to" and e["path"] == edge[1])]
        used.update(hit)
        if not hit:
            left.append(edge)
    return left, [entries[i]["path"] for i in range(len(entries)) if i not in used]


@lru_cache(maxsize=1)
def repo_state():
    config = json.loads(LAYERS.read_text())
    paths = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True).stdout.decode().split("\0")
    paths = [p for p in paths if p and (REPO / p).is_file()]
    texts = {}
    for p in paths:
        try:
            texts[p] = (REPO / p).read_text()
        except (UnicodeDecodeError, OSError):
            pass
    return config, paths, texts


def test_the_config_names_only_known_layers():
    config, _, _ = repo_state()
    layers = set(config["layers"])
    assert layers == {"system", "package", "trust"}
    assert set(config["reads"]) == layers and all(set(v) <= layers for v in config["reads"].values())
    for e in config["files"]:
        assert e["layer"] in layers, e
        assert e.get("hosted_on", "system") in layers, e
    for e in config["transitional"]:
        assert e["direction"] in ("from", "to") and e.get("reason"), e
        phase = e["until_phase"]
        assert phase is None or isinstance(phase, int) or (phase == "permanent" and e.get("accepted")), e


def test_every_tracked_file_has_exactly_one_layer():
    config, paths, _ = repo_state()
    _, problems = assign(config, paths)
    assert not problems, "\n".join(problems)


def test_every_glob_labels_a_file():
    config, paths, _ = repo_state()
    globs = [e["glob"] for e in config["files"]] + [config["library"]["glob"]]
    dead = [g for g in globs if not any(glob_regex(g).match(p) for p in paths)]
    assert not dead, f"globs that match no tracked file: {dead}"


def library_finds_the_repository(owner, texts):
    """Library files whose code uses __file__, the way a module finds repository paths on its own."""
    return sorted(p for p, e in owner.items() if e["layer"] == LIBRARY and p.endswith(".py")
                  and "__file__" in code_text(p, texts.get(p, "")))


def test_the_library_does_not_find_repository_paths_on_its_own():
    config, paths, texts = repo_state()
    owner, _ = assign(config, paths)
    assert any(e["layer"] == LIBRARY for e in owner.values())
    assert not library_finds_the_repository(owner, texts)


def test_no_reference_crosses_a_layer_against_the_flow():
    config, paths, texts = repo_state()
    owner, _ = assign(config, paths)
    left, _ = tolerated(config, violations(config, owner, {p: t for p, t in texts.items() if p in owner}))
    assert not left, "\n".join(f"{a} ({la}) refers to {b} ({lb})" for a, b, la, lb in left)


def test_every_transitional_entry_is_still_needed():
    config, paths, texts = repo_state()
    owner, _ = assign(config, paths)
    _, unused = tolerated(config, violations(config, owner, {p: t for p, t in texts.items() if p in owner}))
    assert not unused, f"transitional entries that tolerate nothing; remove them: {unused}"


# Built from parts, so this file does not carry it.
BANNED = "aydlette-" + "trust-center-tap"


def banned_hits(texts):
    return sorted(p for p, t in texts.items() if BANNED in t)


def test_the_retired_trust_center_plugin_name_appears_nowhere():
    _, _, texts = repo_state()
    assert not banned_hits(texts)


# The checks above, on planted inputs: a bad input must change the result.

PLANTED = {
    "layers": {"system": {}, "package": {}, "trust": {}},
    "reads": {"system": ["system"], "package": ["system", "package"], "trust": ["package", "trust"]},
    "scan_paths": ["scripts/**"],
    "files": [{"glob": "data/*.json", "layer": "system"}, {"glob": "scripts/build-*.py", "layer": "package"},
              {"glob": "scripts/publish.py", "layer": "trust"}],
    "transitional": [],
}


def test_planted_an_unlabeled_file_is_caught():
    _, problems = assign(PLANTED, ["data/decisions.json", "scripts/build-sdr.py", "scripts/stray.py"])
    assert problems == ["scripts/stray.py: matches 0 globs []"]


def test_planted_a_reference_against_the_flow_is_caught():
    owner, _ = assign(PLANTED, ["data/decisions.json", "scripts/build-sdr.py", "scripts/publish.py"])
    texts = {
        "data/decisions.json": "{}",
        "scripts/build-sdr.py": 'DATA = REPO / "data" / "decisions.json"\nOUT = "build/package/sdr.json"\n',
        "scripts/publish.py": '"""Reads data/decisions.json, in a docstring only."""\nsrc = open("data/decisions.json")\n',
    }
    edges = violations(PLANTED, owner, texts)
    assert edges == [("scripts/publish.py", "data/decisions.json", "trust", "system")]
    config = dict(PLANTED, transitional=[{"path": "scripts/publish.py", "direction": "from", "until_phase": 3, "reason": "x"},
                                         {"path": "scripts/build-sdr.py", "direction": "from", "until_phase": 4, "reason": "y"}])
    left, unused = tolerated(config, edges)
    assert left == [] and unused == ["scripts/build-sdr.py"]


def test_planted_a_library_that_reads_a_layer_is_caught():
    config = dict(PLANTED, library={"glob": "scripts/lib/**"})
    paths = ["data/decisions.json", "scripts/build-sdr.py", "scripts/publish.py", "scripts/lib/_util.py", "scripts/lib/_ok.py"]
    owner, problems = assign(config, paths)
    assert not problems
    texts = {
        "data/decisions.json": "{}",
        "scripts/build-sdr.py": "import _util\n",
        "scripts/publish.py": "import _ok\n",
        "scripts/lib/_util.py": 'import _ok\nDEFAULT = Path(__file__).parent.parent / "data" / "decisions.json"\n',
        "scripts/lib/_ok.py": "def f(path):\n    return open(path).read()\n",
    }
    assert violations(config, owner, texts) == [("scripts/lib/_util.py", "data/decisions.json", "library", "system")]
    assert library_finds_the_repository(owner, texts) == ["scripts/lib/_util.py"]


def test_planted_a_package_write_to_the_published_tree_is_caught():
    owner, _ = assign(PLANTED, ["data/decisions.json", "scripts/build-sdr.py"])
    edges = violations(PLANTED, owner, {"scripts/build-sdr.py": 'out = "../website/.well-known/sdr.json"\n'})
    assert edges == [("scripts/build-sdr.py", "website/.well-known/", "package", "trust")]


def test_planted_the_banned_name_is_caught():
    texts = {"README.md": "see aydlette-trust-center" + "-tap for details", "docs/a.md": "aydlette-vdr-tap"}
    assert banned_hits(texts) == ["README.md"]
