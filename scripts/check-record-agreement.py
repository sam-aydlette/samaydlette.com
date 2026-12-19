#!/usr/bin/env python3
"""Records agree with each other, with the repository's prose and with git (records.agree).

A fact kept in two places drifts: DEC-001's closure date said 2026-05-08 in the
decision register while the README, the architecture decisions and the commit
that closed it said 2026-06-15. This gate fails when two statements of the same
fact disagree. It checks three things:

1. Prose. Every tracked Markdown and HTML file (not test fixtures, not generated
   /.well-known/ output) is read line by line. Markdown link targets, HTML tags,
   ** and backticks are removed first, so `[POAM-001](../data/decisions.json)`
   reads as `POAM-001`. A claim is exactly: a record ID (DEC-NNN, POAM-NNN, which
   maps to its DEC through former_id, or SCN-YYYY-NNN), then at most 80
   characters with no full stop or semicolon, then one of the verbs below, an
   optional "on", and an ISO date. A claim with another ID or date between the
   ID and the verb is skipped, never guessed. The verb picks the field compared:

       decision  closed, remediated -> closed_on     decided -> decided_on
       SCN       closed -> the date in its status ("Closed <date>, verified")
                 initiated, opened -> date_initiated

   An SCN's "closed" is its verified closure, not date_finished: a change can
   finish on one day and be verified closed on a later one.
2. SCN records. Each register row's status (open, or closed on a date) must be
   the same in its record's Status line and its README row.
3. Git. A closed decision or SCN may not be closed before a pull request it
   cites (#NNN) merged. Merge dates come from first-parent history; in a
   shallow clone this check is reported as skipped.

Undated status words ("remains open") are not judged: they need the date a
document speaks for. The run prints how many claims it checked, agreed and
skipped, then each disagreement with its file and line. Exit 1 on any
disagreement. Stdlib only.

    check-record-agreement.py [--root DIR]
"""

import argparse
import csv
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID = r"(DEC-\d{3}|POAM-\d{3}|SCN-\d{4}-\d{3})"
DATE = r"\d{4}-\d{2}-\d{2}"
VERBS = {  # verb -> (decision field, SCN field)
    "closed": ("closed_on", "status_date"),
    "remediated": ("closed_on", None),
    "decided": ("decided_on", None),
    "initiated": (None, "date_initiated"),
    "opened": (None, "date_initiated"),
}
CLAIM = re.compile(ID + r"([^.;\n]{0,80}?)\b(" + "|".join(VERBS) + r")\b(?:\s+on)?[\s:,]*(" + DATE + ")", re.I)
SKIP_PREFIXES = ("tests/system/fixtures/", "tests/package/fixtures/", "tests/trust/fixtures/", "website/.well-known/")
STATUS = re.compile(r"^\W*(closed)\s+(" + DATE + r")|^\W*(open)\b", re.I)
CITED = re.compile(r"(?<![\w/])#(\d{2,5})\b")


def _clean(line):
    line = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", line)
    line = re.sub(r"<[^>]+>", "", line)
    return line.replace("**", "").replace("`", "")


def status_of(text):
    """'open', 'closed YYYY-MM-DD', or None when the text states neither."""
    m = STATUS.match(text or "")
    if not m:
        return None
    return f"closed {m.group(2)}" if m.group(1) else "open"


def load(root):
    decisions = json.loads((root / "data" / "system" / "decisions.json").read_text())["decisions"]
    dec = {d["id"]: d for d in decisions}
    former = {d["former_id"]: d["id"] for d in decisions if d.get("former_id")}
    with (root / "docs" / "scn" / "scn-register.csv").open(newline="", encoding="utf-8") as f:
        scn = {r["scn_id"]: r for r in csv.DictReader(f)}
    return dec, former, scn


def prose_files(root):
    r = subprocess.run(["git", "ls-files", "-z", "--", "*.md", "*.html"], cwd=root, capture_output=True, check=False)
    if r.returncode == 0 and r.stdout:
        names = [n for n in r.stdout.decode().split("\0") if n]
    else:  # not a git checkout (a fixture tree): every file under it
        names = [str(p.relative_to(root)) for p in root.rglob("*") if p.suffix in (".md", ".html")]
    return sorted(n for n in names if not n.startswith(SKIP_PREFIXES))


def check_prose(root, dec, former, scn, stats, problems):
    for name in prose_files(root):
        try:
            lines = (root / name).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, raw in enumerate(lines, start=1):
            for m in CLAIM.finditer(_clean(raw)):
                if re.search(ID, m.group(2)) or re.search(DATE, m.group(2)):
                    stats["skipped: another ID or date in between"] += 1
                    continue
                rid, verb, date = former.get(m.group(1), m.group(1)), m.group(3).lower(), m.group(4)
                is_dec = rid.startswith("DEC")
                rec = (dec if is_dec else scn).get(rid)
                field = VERBS[verb][0 if is_dec else 1]
                if rec is None or field is None:
                    stats["skipped: no record or no field for that verb"] += 1
                    continue
                if field == "status_date":
                    st = status_of(rec.get("status"))
                    value = st.split()[1] if st and st.startswith("closed") else None
                else:
                    value = rec.get(field) or None
                if value is None:
                    stats["skipped: the record has no value for it"] += 1
                    continue
                stats["checked"] += 1
                if value == date:
                    stats["agree"] += 1
                else:
                    problems.append(f"{name}:{n}: says {m.group(1)} {verb} {date}; the record's "
                                    f"{'closure in its status' if field == 'status_date' else field} is {value}")


def check_scn_records(root, scn, stats, problems):
    readme = (root / "docs" / "scn" / "README.md").read_text(encoding="utf-8")
    for sid, row in scn.items():
        want = status_of(row.get("status"))
        found = sorted((root / "docs" / "scn").glob(f"{sid}-*.md"))
        rec = found[0].read_text(encoding="utf-8") if len(found) == 1 else ""
        k = re.search(r"^\|\s*\*\*Status\*\*\s*\|([^|\n]+)\|", rec, re.M)
        m = re.search(r"^\|\s*\[" + re.escape(sid) + r"\][^\n]*\|([^|\n]+)\|\s*$", readme, re.M)
        got = {"register": want, "record": status_of(k.group(1)) if k else None,
               "README": status_of(m.group(1)) if m else None}
        stats["SCN records compared"] += 1
        if len(set(got.values())) != 1:
            problems.append(f"{sid}: status differs: " + ", ".join(f"{w} {v or 'missing'}" for w, v in got.items()))


def merge_dates(root):
    """{PR number: merge date} from first-parent history, or None in a shallow clone."""
    shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=root, capture_output=True,
                             text=True, check=False)
    if shallow.returncode != 0 or shallow.stdout.strip() != "false":
        return None
    log = subprocess.run(["git", "log", "--first-parent", "--format=%cs %s", "HEAD"], cwd=root,
                         capture_output=True, text=True, check=False).stdout
    out = {}
    for line in log.splitlines():
        day, _, subject = line.partition(" ")
        m = re.match(r"Merge pull request #(\d+)", subject) or re.search(r"\(#(\d+)\)$", subject)
        if m:
            out.setdefault(int(m.group(1)), day)
    return out


def check_git(root, dec, scn, stats, problems):
    merged = merge_dates(root)
    if merged is None:
        stats["skipped: git history is shallow, so merge dates are unknown"] += 1
        return
    closed = [(d["id"], d["closed_on"], json.dumps(d)) for d in dec.values()
              if d.get("status") == "closed" and d.get("closed_on")]
    for sid, row in scn.items():
        st = status_of(row.get("status"))
        if st and st.startswith("closed"):
            closed.append((sid, st.split()[1], row.get("plan_and_timeline", "") + " " + row.get("status", "")))
    for rid, day, text in closed:
        for pr in sorted({int(x) for x in CITED.findall(text)}):
            if pr not in merged:
                continue
            stats["cited pull requests compared"] += 1
            if merged[pr] > day:
                problems.append(f"{rid}: closed {day}, but it cites #{pr}, which merged {merged[pr]}")


def run(root):
    dec, former, scn = load(root)
    stats, problems = Counter(), []
    check_prose(root, dec, former, scn, stats, problems)
    check_scn_records(root, scn, stats, problems)
    check_git(root, dec, scn, stats, problems)
    return stats, problems


def main(argv=None):
    ap = argparse.ArgumentParser(description="Records agree with each other, the prose and git (records.agree).")
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args(argv)
    stats, problems = run(Path(a.root).resolve())
    print("records.agree: " + ", ".join(f"{k} {v}" for k, v in sorted(stats.items())))
    for p in problems:
        print(f"::error::records.agree: {p}")
    if problems:
        print(f"records.agree: {len(problems)} disagreement(s). Fix the record or the statement, whichever is wrong.")
        return 1
    print("records.agree: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
