#!/usr/bin/env python3
# =============================================================================
# SIGNIFICANT CHANGE EVALUATION LOG  (CR26 SCN-CSO-MAR, SCN-CSO-HRM)
# =============================================================================
# The audit record of every significant change evaluation (SCN-CSO-EVA): one
# entry per pull request merged into main since the first SCN in the register,
# in JSON and Markdown (SCN-CSO-HRM). Every change reaches main through a pull
# request, so this is every change.
#
# A pull request merged after the security impact analysis existed is
# evaluated again here, with scripts/package/sia.py, the questions file as it stood
# when the change merged (the merge commit's first parent) and the merged
# diff. The entry records the answers, the declared SCN-Type, the derived type
# and whether they agree. A pull request merged before the analysis existed
# records only its declared type: there was nothing to derive it from.
#
# Pull request descriptions come from GitHub and can be edited after merge, so
# each entry carries the SHA-256 of the description it was evaluated from.
#
# Fail-closed: a pull request merged before this commit whose merge commit is
# not in its history, or a malformed input line, stops the build.
#
#   gh api --paginate 'repos/OWNER/REPO/pulls?state=closed&base=main&per_page=100' \
#     --jq '.[] | select(.merged_at != null) | {number, title, body, merged_at, merge_commit_sha, author: .user.login}' \
#     > merged-prs.jsonl
#   build-scn-evaluations.py --prs merged-prs.jsonl --scn-register ../docs/scn/scn-register.csv --ksi-signal ksi-signal.json
# =============================================================================

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import sia  # noqa: E402
from _redact import redact_text  # noqa: E402
from _common import commit as _commit, fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
REGISTER = REPO / "docs" / "scn" / "scn-register.csv"
QUESTIONS_PATH = "data/sia-questions.json"
# The publication screen (infrastructure/schemas/gitleaks.toml) refuses address
# literals and email addresses; descriptions are free text, so they are masked.
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:/[0-9]{1,2})?\b")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
SHA = re.compile(r"^[0-9a-f]{40}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RECORD_RE = re.compile(r"^\s*#{0,2}\s*SCN-Record:\s*(SCN-\d{4}-\d{3})\b", re.I | re.M)
RATIONALE_RE = re.compile(r"^\s*#{0,2}\s*SCN-Rationale:\s*(.+)$", re.I | re.M)
AVAILABILITY = ("Published here, signed, on every deploy, in JSON and Markdown, and listed in the certification "
                "package overview. Anyone may fetch it, FedRAMP included; nothing in it is withheld.")
METHOD = ("Each pull request merged into main since the first SCN in the register. Where the security impact "
          "analysis existed when the change merged, it is run again over the merged diff with the questions as "
          "they stood then (method: analysis). Earlier changes record only the SCN-Type they declared (method: "
          "declaration); a missing SCN-Type meant routine-recurring under the change management policy.")


# The registers this script reads. The shared library (scripts/lib/) names no
# repository path, so the caller passes them in.
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"


def _fail(msg):
    raise SystemExit(f"::error::SCN evaluations: {msg} (fail-closed)")


def _text(value):
    """Free text from a pull request description, safe to publish."""
    if value is None:
        return None
    return EMAIL.sub("[email]", IPV4.sub("[address]", redact_text(str(value)))).strip()


def _git(*args, check=True):
    r = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        _fail(f"git {' '.join(args[:2])}: {r.stderr.strip()[:200]}")
    return r


def first_scn_date(register=REGISTER):
    """The earliest date_initiated in the SCN register: where the log starts."""
    spec = importlib.util.spec_from_file_location("build_scn", Path(__file__).resolve().parent / "build-scn.py")
    scn = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scn)
    dates = [r["date_initiated"].strip() for r in scn.read_register(register) if DATE.match(r["date_initiated"].strip())]
    if not dates:
        _fail(f"{register} has no date_initiated")
    return min(dates)


def read_prs(path):
    """Merged pull requests, one JSON object per line."""
    out = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            p = json.loads(line)
        except ValueError as e:
            _fail(f"{path} line {n}: {e}")
        if not (isinstance(p.get("number"), int) and isinstance(p.get("merged_at"), str)
                and SHA.match(p.get("merge_commit_sha") or "")):
            _fail(f"{path} line {n}: needs number, merged_at and a merge_commit_sha")
        out.append(p)
    numbers = [p["number"] for p in out]
    if len(numbers) != len(set(numbers)):
        _fail(f"{path} lists a pull request twice")
    return out


def questions_at(rev):
    """The questions file as it stood at `rev`, or None when it did not exist yet."""
    r = _git("show", f"{rev}:{QUESTIONS_PATH}", check=False)
    if r.returncode != 0:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as f:
        f.write(r.stdout)
        f.flush()
        return sia.load_questions(f.name)


def evaluate(pr):
    """One audit entry for a merged pull request."""
    body = pr.get("body") or ""
    merge = pr["merge_commit_sha"]
    base = _git("rev-parse", "--verify", "--end-of-options", f"{merge}^1").stdout.strip()
    record = RECORD_RE.search(body)
    rationale = RATIONALE_RE.search(body)
    e = {
        "pr": pr["number"],
        "title": _text(pr.get("title") or ""),
        "merged_at": pr["merged_at"],
        "merge_commit": merge,
        "author": pr.get("author"),
        "scn_record": record.group(1).upper() if record else None,
        "rationale": _text(rationale.group(1)) if rationale else None,
        "description_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    doc = questions_at(base)
    if doc is None:
        m = sia.TAG_RE.search(body)
        e.update(method="declaration", declared=m.group(1).strip().lower() if m else None, derived=None,
                 agrees=None, rules_at=None, category=None, answers=[], errors=[])
        return e
    diff = _git("diff", "--no-renames", "-U0", "--no-color", "--end-of-options", base, merge).stdout
    try:
        ev = sia.evaluate(doc, body, sia.parse_diff(diff), pr.get("author"))
    except SystemExit as exc:  # sia fails closed on an unreadable SIA block
        m = sia.TAG_RE.search(body)
        e.update(method="analysis", declared=m.group(1).strip().lower() if m else None, derived=None,
                 agrees=False, rules_at=base, category=None, answers=[], errors=[_text(str(exc).replace("::error::", ""))])
        return e
    declared = ev["declared"]
    agrees = None if declared == "emergency" else (declared or ev["outcome"]) == ev["outcome"] and not ev["errors"]
    e.update(method="analysis", declared=declared, derived=ev["outcome"], agrees=agrees, rules_at=base,
             category=ev["category"],
             answers=[{"id": q, "answer": a, "reason": _text(r)} for q, a, r, _, why in ev["rows"] if a == "yes" or r or why],
             errors=[_text(x) for x in ev["errors"]])
    return e


def build(prs, since, head, signal_id, now, commit):
    head_time = _git("show", "-s", "--format=%cI", head).stdout.strip()
    head_utc = datetime.fromisoformat(head_time).astimezone(timezone.utc)
    entries = []
    for pr in prs:
        if pr["merged_at"][:10] < since:
            continue
        in_history = _git("merge-base", "--is-ancestor", pr["merge_commit_sha"], head, check=False).returncode == 0
        if not in_history:
            merged = datetime.fromisoformat(pr["merged_at"].replace("Z", "+00:00"))
            if merged <= head_utc:
                _fail(f"#{pr['number']} merged before this commit but its merge commit is not in its history")
            continue  # merged after the commit being built
        entries.append(evaluate(pr))
    if not entries:
        _fail(f"no merged pull requests since {since}")
    entries.sort(key=lambda x: (x["merged_at"], x["pr"]), reverse=True)
    return {
        "fedramp_id": fedramp_id(SYSTEM_PROFILE),
        "signal_id": signal_id,
        "emitted_at": now.isoformat(),
        "commit": commit,
        "since": since,
        "method": METHOD,
        "availability": AVAILABILITY,  # SCN-CSO-MAR: how FedRAMP obtains the records
        "summary": {
            "evaluations": len(entries),
            "by_method": dict(Counter(x["method"] for x in entries)),
            "by_type": dict(Counter(x["derived"] or x["declared"] or "none declared" for x in entries)),
            "disagreements": sum(1 for x in entries if x["agrees"] is False),
        },
        "evaluations": entries,
    }


def render_markdown(doc):
    s = doc["summary"]
    out = ["# Significant change evaluations", "",
           f"_{s['evaluations']} pull requests merged since {doc['since']}. Built {doc['emitted_at']} from commit "
           f"`{doc['commit']}`, inventory `{doc['signal_id']}`._", "",
           doc["method"], "", doc["availability"], "",
           "- **By method:** " + ", ".join(f"{k} {v}" for k, v in sorted(s["by_method"].items())),
           "- **By type:** " + ", ".join(f"{k} {v}" for k, v in sorted(s["by_type"].items())),
           f"- **Declared and derived types disagree:** {s['disagreements']}", "",
           "| PR | Merged | Title | Declared | Derived | Agree | SCN record | Answered yes |",
           "|---|---|---|---|---|---|---|---|"]
    agree = {True: "yes", False: "**no**", None: "n/a"}
    for x in doc["evaluations"]:
        yes = ", ".join(a["id"] for a in x["answers"] if a["answer"] == "yes")
        out.append(f"| #{x['pr']} | {x['merged_at'][:10]} | {sia._cell(x['title'])} | {sia._cell(x['declared'] or 'none')} | "
                   f"{x['derived'] or 'n/a'} | {agree[x['agrees']]} | {x['scn_record'] or ''} | {yes} |")
    out += ["", "_Source of truth: the signed `scn-evaluations.json`, which also carries each answer's reason. "
            "Rules: SCN-CSO-EVA, SCN-CSO-MAR, SCN-CSO-HRM._"]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="The significant change evaluation log (SCN-CSO-MAR).")
    ap.add_argument("--prs", required=True, help="merged pull requests, one JSON object per line")
    ap.add_argument("--scn-register", default=str(REGISTER))
    ap.add_argument("--ksi-signal", default="ksi-signal.json")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--output", default="scn-evaluations.json")
    ap.add_argument("--md-output", default="scn-evaluations.md")
    a = ap.parse_args(argv)
    try:
        signal_id = json.loads(Path(a.ksi_signal).read_text())["signal_id"]
    except (OSError, ValueError, KeyError) as e:
        _fail(f"no signal_id from {a.ksi_signal} ({e})")
    doc = build(read_prs(a.prs), first_scn_date(a.scn_register), a.head, signal_id,
                datetime.now(timezone.utc), _commit())
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    Path(a.md_output).write_text(render_markdown(doc) + "\n")
    print(f"scn-evaluations: {doc['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
