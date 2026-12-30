import http.client
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from csp_policy_workbench.cli import main
from csp_policy_workbench.server import create_server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def test_cli_lint(capsys):
    assert main(["lint", str(EXAMPLES / "legacy-site.txt"), "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "Grade F" in out
    assert "CRITICAL" in out
    assert "\033[" not in out


def test_cli_json_and_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO("default-src 'self'"))
    assert main(["lint", "-", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["parsed"][0]["directives"][0]["name"] == "default-src"


def test_cli_check(capsys):
    policy = str(EXAMPLES / "strict-site.txt")
    assert main(["check", policy, "/image.png", "--type", "img"]) == 0
    assert "ALLOWED" in capsys.readouterr().out
    assert main(["check", policy, "https://other.example/image.png", "-t", "img"]) == 1
    assert "BLOCKED" in capsys.readouterr().out


def test_cli_suggest_and_diff(capsys):
    assert main(["suggest", str(EXAMPLES / "reports-reporting-api.json")]) == 0
    out = capsys.readouterr().out
    assert "Suggested policy" in out
    assert "frame-src" in out
    assert main(["diff", str(EXAMPLES / "legacy-site.txt"), str(EXAMPLES / "strict-site.txt")]) == 0
    out = capsys.readouterr().out
    assert "Grade: F" in out
    assert "- 'unsafe-inline'" in out


def test_cli_errors(capsys):
    assert main(["lint", "@does-not-exist.txt"]) == 2
    assert "error:" in capsys.readouterr().err


def test_module_entrypoint():
    result = subprocess.run(
        [sys.executable, "-m", "csp_policy_workbench", "--version"],
        cwd=ROOT, text=True, capture_output=True, check=True,
    )
    assert result.stdout.strip() == "0.1.0"


@pytest.fixture
def server():
    httpd = create_server(0, quiet=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=2)


def request(server, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    data = None
    h = dict(headers or {})
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=h)
    response = conn.getresponse()
    content = response.read()
    status, response_headers = response.status, dict(response.getheaders())
    conn.close()
    return status, response_headers, content


def test_server_serves_ui_and_examples(server):
    assert server.server_address[0] == "127.0.0.1"
    status, headers, body = request(server, "GET", "/")
    assert status == 200
    assert b"CSP Policy Workbench" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    for path in ("/static/app.js", "/static/style.css"):
        assert request(server, "GET", path)[0] == 200
    status, _, body = request(server, "GET", "/api/examples")
    assert status == 200
    assert len(json.loads(body)["examples"]) == 4
    assert request(server, "GET", "/../pyproject.toml")[0] == 404


def test_server_api_end_to_end(server):
    policy = (EXAMPLES / "legacy-site.txt").read_text()
    status, _, body = request(server, "POST", "/api/analyze", {"policy": policy})
    assert status == 200
    assert json.loads(body)["lint"]["grade"] == "F"

    status, _, body = request(server, "POST", "/api/check", {
        "policy": policy, "resource": "/app.js", "type": "script",
        "origin": "https://example.com",
    })
    assert status == 200
    assert json.loads(body)["matched"] == "'self'"

    reports = (EXAMPLES / "reports-legacy.json").read_text()
    status, _, body = request(server, "POST", "/api/suggest", {"reports": reports})
    assert status == 200
    suggestion = json.loads(body)["policy"]

    status, _, body = request(server, "POST", "/api/diff", {"before": policy, "after": suggestion})
    assert status == 200
    assert not json.loads(body)["identical"]


def test_server_rejects_bad_requests(server):
    assert request(server, "POST", "/api/analyze", b"{")[0] == 400
    assert request(server, "POST", "/api/analyze", [])[0] == 400
    assert request(server, "POST", "/api/analyze", {"policy": 3})[0] == 400
    assert request(server, "POST", "/api/suggest", {"reports": "bad"})[0] == 400
    assert request(server, "POST", "/api/analyze", {"policy": ""},
                   {"Content-Type": "text/plain"})[0] == 415
    assert request(server, "GET", "/", headers={"Host": "attacker.example"})[0] == 403
    assert request(server, "POST", "/api/analyze", {"policy": ""},
                   {"Origin": "https://attacker.example"})[0] == 403
    assert request(server, "POST", "/api/analyze", {"policy": ""},
                   {"Content-Length": str(2 * 1024 * 1024)})[0] == 413
