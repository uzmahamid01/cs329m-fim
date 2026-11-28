"""Local web server for `fim demo`.

GET /        and POST /api/rank     the advisory page
GET /issues  and POST /api/issues   the GitHub-issue page
"""

from __future__ import annotations

import json
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fim import demo
from fim.demo import issues

PAGE = Path(__file__).with_name("page.html")
ISSUES_PAGE = Path(__file__).with_name("issues.html")
MAX_BODY = 64 * 1024


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, default=str).encode(), "application/json")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        elif path in ("/issues", "/issues.html"):
            self._send(200, ISSUES_PAGE.read_bytes(), "text/html; charset=utf-8")
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path not in ("/api/rank", "/api/issues"):
            return self._json(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_BODY:
                return self._json(413, {"error": "input too large"})
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._json(400, {"error": "request body must be JSON"})
            inputs = [str(x) for x in req.get("inputs", [])][:50]
            if self.path == "/api/issues":
                return self._json(200, issues.rank_issues(inputs, str(req.get("model", "gpt-oss-120b"))))
            self._json(200, demo.rank_inputs(inputs, req.get("view", "primary"), bool(req.get("llm", True)),
                                             str(req.get("model", demo.DEFAULT_MODEL))))
        except demo.InputError as e:
            self._json(400, {"error": str(e)})
        except Exception as e:
            traceback.print_exc()
            self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def log_message(self, fmt, *args):  # quieter console: only API calls
        if self.path.startswith("/api"):
            super().log_message(fmt, *args)


def serve(port: int = 8330, open_browser: bool = True):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"FIM demo at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
