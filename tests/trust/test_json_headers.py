"""FedRAMP JSON Schemas (FRC-CSO-JSN): scripts/trust/check-json-headers.py fails a
published JSON file unless it serves CORS, Content-Type application/json and
X-Content-Type-Options nosniff, asked the way a web app on another origin asks."""

import importlib.util
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_json_headers", REPO / "scripts" / "trust" / "check-json-headers.py")
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

GOOD = {"Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Access-Control-Allow-Origin": "*"}
SERVED = {}  # path -> headers the test server sends


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server's name)
        name = self.path.rsplit("/", 1)[-1]
        if name not in SERVED:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        for k, v in SERVED[name].items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/.well-known"
    srv.shutdown()


def _check(base, capsys, **headers):
    SERVED["a.json"] = headers
    code = chk.main(["--base", base, "a.json"])
    return code, capsys.readouterr()


def test_all_three_headers_pass(base, capsys):
    code, out = _check(base, capsys, **GOOD)
    assert code == 0 and "1 file(s) serve CORS" in out.out


@pytest.mark.parametrize("drop,missing", [
    ("Access-Control-Allow-Origin", "Access-Control-Allow-Origin does not admit another origin"),
    ("X-Content-Type-Options", "X-Content-Type-Options is not nosniff"),
    ("Content-Type", "not application/json"),
])
def test_each_missing_header_fails_and_is_named(base, capsys, drop, missing):
    code, out = _check(base, capsys, **{k: v for k, v in GOOD.items() if k != drop})
    assert code == 1 and "a.json: " in out.err and missing in out.err


def test_a_wrong_content_type_or_a_single_other_origin_fails(base, capsys):
    code, out = _check(base, capsys, **{**GOOD, "Content-Type": "text/plain"})
    assert code == 1 and "Content-Type is text/plain" in out.err
    code, out = _check(base, capsys, **{**GOOD, "Access-Control-Allow-Origin": "https://samaydlette.com"})
    assert code == 1 and "Access-Control-Allow-Origin" in out.err


def test_a_file_that_cannot_be_fetched_fails(base, capsys):
    code = chk.main(["--base", base, "absent.json"])
    assert code == 1 and "could not be fetched" in capsys.readouterr().err


def test_only_https_or_a_local_server_is_asked():
    with pytest.raises(SystemExit):
        chk.main(["--base", "http://example.org/.well-known", "a.json"])
