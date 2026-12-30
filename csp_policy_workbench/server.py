import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .diff import compare
from .lint import lint
from .matching import RESOURCE_TYPES, evaluate
from .parser import parse
from .reports import suggest

STATIC = Path(__file__).parent / "static"
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
MAX_BODY = 1024 * 1024

FILES = {
    "/": (STATIC / "index.html", "text/html; charset=utf-8"),
    "/index.html": (STATIC / "index.html", "text/html; charset=utf-8"),
    "/static/app.js": (STATIC / "app.js", "text/javascript; charset=utf-8"),
    "/static/style.css": (STATIC / "style.css", "text/css; charset=utf-8"),
}

EXAMPLE_FILES = {
    "legacy": "legacy-site.txt",
    "strict": "strict-site.txt",
    "legacy_reports": "reports-legacy.json",
    "modern_reports": "reports-reporting-api.json",
}


def _text(data, key, default=None):
    value = data.get(key, default)
    if value is None and default is None:
        raise ValueError(f"Missing field: {key}")
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string.")
    return value


def _bool(data, key):
    value = data.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false.")
    return value


def handle_api(path, data):
    if not isinstance(data, dict):
        raise ValueError("Request body must be a JSON object.")
    if path == "/api/analyze":
        policies = parse(_text(data, "policy"))
        return {
            "lint": lint(policies),
            "policies": [p.to_dict() for p in policies],
        }
    if path == "/api/check":
        content = data.get("content")
        if content is not None and not isinstance(content, str):
            raise ValueError("content must be a string.")
        return evaluate(
            _text(data, "policy"),
            _text(data, "resource", ""),
            _text(data, "type", "script"),
            _text(data, "origin", "https://example.com"),
            nonce=_text(data, "nonce", "") or None,
            inline=_bool(data, "inline"),
            content=content,
            integrity=_text(data, "integrity", "") or None,
            dynamic=_bool(data, "dynamic"),
            redirected=_bool(data, "redirected"),
        )
    if path == "/api/suggest":
        reports = data.get("reports")
        if reports is None:
            raise ValueError("Missing field: reports")
        return suggest(
            reports,
            base_policy=_text(data, "policy", ""),
            mode=_text(data, "mode", "observed"),
        )
    if path == "/api/diff":
        before, after = _text(data, "before"), _text(data, "after")
        result = compare(before, after)
        result["before_lint"] = lint(before)
        result["after_lint"] = lint(after)
        return result
    raise KeyError(path)


class Handler(BaseHTTPRequestHandler):
    server_version = f"CSPWorkbench/{__version__}"

    def log_message(self, format, *args):
        if not getattr(self.server, "quiet", False):
            super().log_message(format, *args)

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _local_request(self):
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = self.headers.get("Host", "").lower()
        if host not in allowed:
            self._send(403, {"error": "Host is not allowed."})
            return False
        origin = self.headers.get("Origin")
        if origin and origin.lower() not in {f"http://{h}" for h in allowed}:
            self._send(403, {"error": "Cross-origin requests are not allowed."})
            return False
        return True

    def do_GET(self):
        if not self._local_request():
            return
        path = urlsplit(self.path).path
        if path in FILES:
            file, content_type = FILES[path]
            try:
                self._send(200, file.read_bytes(), content_type)
            except FileNotFoundError:
                self._send(404, {"error": "File not found."})
            return
        if path == "/api/examples":
            examples = {}
            for key, name in EXAMPLE_FILES.items():
                for directory in (STATIC / "examples", EXAMPLES):
                    file = directory / name
                    if file.is_file():
                        examples[key] = file.read_text(encoding="utf-8").strip()
                        break
            self._send(200, {
                "examples": examples,
                "resource_types": list(RESOURCE_TYPES),
                "version": __version__,
            })
            return
        self._send(404, {"error": "Not found."})

    def do_POST(self):
        if not self._local_request():
            return
        path = urlsplit(self.path).path
        if path not in ("/api/analyze", "/api/check", "/api/suggest", "/api/diff"):
            self._send(404, {"error": "Not found."})
            return
        if self.headers.get_content_type() != "application/json":
            self._send(415, {"error": "Expected application/json."})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(411, {"error": "A valid Content-Length is required."})
            return
        if length < 0:
            self._send(400, {"error": "Invalid Content-Length."})
            return
        if length > MAX_BODY:
            self._send(413, {"error": "Request body exceeds 1 MB."})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            result = handle_api(path, data)
        except (ValueError, UnicodeError) as exc:
            self._send(400, {"error": str(exc)})
            return
        self._send(200, result)


def create_server(port=8765, quiet=False):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.quiet = quiet
    return server


def serve(port=8765):
    server = create_server(port)
    print(f"CSP Policy Workbench running at http://127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
