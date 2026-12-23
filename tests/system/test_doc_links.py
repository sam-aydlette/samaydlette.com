"""Every relative link in the documentation leads to a tracked file.

Moving data/decisions.json into data/system/ left nine links to it, and to moved
scripts, pointing nowhere, and nothing noticed. A link to an untracked file is
broken too: it works on the machine that built it and nowhere else.
"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
LINK = re.compile(r'\[[^\]]*\]\(([^)\s]+)\)')
CODE = re.compile(r'```.*?```', re.S)
OURS = 'https://github.com/sam-aydlette/samaydlette.com/blob/main/'


def tracked():
    out = subprocess.run(['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return set(out.splitlines())


def anchor(heading):
    """The fragment GitHub gives a heading."""
    return re.sub(r'[^\w\- ]', '', heading.strip().lower()).replace(' ', '-')


def broken_links(text, here, files):
    """Links in `text`, a Markdown file at repo path `here`, that lead to no tracked file."""
    bad = []
    for link in LINK.findall(CODE.sub('', text)):
        target = link.split('#', 1)[0]
        if not target or re.match(r'[a-z]+:', target):
            continue
        path = (ROOT / here).parent.joinpath(target).resolve()
        rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else None
        if rel not in files and not any(f.startswith(f'{rel}/') for f in files):
            bad.append(f'{here}: {link}')
    return bad


def test_every_documentation_link_leads_to_a_tracked_file():
    files = tracked()
    docs = sorted(f for f in files if f.endswith('.md') and (f.startswith('docs/') or '/' not in f))
    assert len(docs) > 50, docs
    bad = [b for d in docs for b in broken_links((ROOT / d).read_text(encoding='utf-8'), d, files)]
    assert not bad, 'broken links:\n' + '\n'.join(bad)


def test_known_bad_links_are_found():
    files = {'docs/a.md', 'data/system/decisions.json'}
    text = ('[ok](a.md) [ok](../data/system/decisions.json#x) [ok](https://example.com) [ok](#here) [ok](../data/system/) '
            '[moved](../data/decisions.json) [outside](../../elsewhere.md) [untracked](../website/.well-known/ksi-signal.json)')
    assert broken_links(text, 'docs/b.md', files) == [
        'docs/b.md: ../data/decisions.json', 'docs/b.md: ../../elsewhere.md',
        'docs/b.md: ../website/.well-known/ksi-signal.json']


def test_security_txt_links_lead_to_a_file_and_heading():
    links = re.findall(re.escape(OURS) + r'(\S+)', (ROOT / 'website/.well-known/security.txt').read_text())
    assert links
    for link in links:
        path, _, fragment = link.partition('#')
        text = (ROOT / path).read_text(encoding='utf-8')
        assert not fragment or fragment in {anchor(h) for h in re.findall(r'^#+ (.+)$', text, re.M)}, link
