"""Published pages match the inventory (VDR-TFR-MVX; scripts/system/check-page-hashes.py).

The nightly fetches every html_artifact the verified inventory lists and
compares its SHA-256 with the hash recorded at deploy. A changed page, a
missing page or a malformed inventory entry fails the check.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("page_hashes", REPO / "scripts" / "system" / "check-page-hashes.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def site(tmp_path, pages, recorded=None):
    """A served directory and an inventory recording each page's hash (or `recorded`)."""
    root = tmp_path / "site"
    comps = []
    for path, body in pages.items():
        f = root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(body)
        digest = (recorded or {}).get(path, hashlib.sha256(body).hexdigest())
        comps.append({"component_id": f"html::{path}", "type": "html_artifact",
                      "global_id": {"sha256": digest}, "attributes": {"path": path}})
    comps.append({"component_id": "npm::x", "type": "npm_package"})
    inv = tmp_path / "ksi-signal.json"
    inv.write_text(json.dumps({"components": comps}))
    return str(inv), root.as_uri()


def run(inv, origin):
    return mod.main(["--inventory", inv, "--origin", origin])


def test_pages_that_match_pass(tmp_path):
    assert run(*site(tmp_path, {"index.html": b"a", "pages/one.html": b"b"})) == 0


def test_a_changed_page_fails(tmp_path, capsys):
    inv, origin = site(tmp_path, {"index.html": b"a", "pages/one.html": b"b"}, recorded={"pages/one.html": "0" * 64})
    assert run(inv, origin) == 1
    assert "pages/one.html: served sha256" in capsys.readouterr().err


def test_a_missing_page_fails(tmp_path, capsys):
    inv, origin = site(tmp_path, {"index.html": b"a"})
    (Path(origin.removeprefix("file://")) / "index.html").unlink()
    assert run(inv, origin) == 1
    assert "could not fetch" in capsys.readouterr().err


@pytest.mark.parametrize("path", ["/etc/passwd", "../outside.html", ""])
def test_a_page_path_outside_the_site_fails_closed(tmp_path, path):
    inv = tmp_path / "ksi-signal.json"
    inv.write_text(json.dumps({"components": [{"component_id": "html::x", "type": "html_artifact",
                                               "global_id": {"sha256": "0" * 64}, "attributes": {"path": path}}]}))
    assert run(str(inv), tmp_path.as_uri()) == 1


def test_an_inventory_without_pages_fails_closed(tmp_path):
    inv = tmp_path / "ksi-signal.json"
    inv.write_text(json.dumps({"components": []}))
    assert run(str(inv), tmp_path.as_uri()) == 1
