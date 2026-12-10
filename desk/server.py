#!/usr/bin/env python3
"""Web signing desk (stdlib only, no third-party dependencies).

Routes
  GET  /                 desk page
  GET  /api/status       ledger + live state + changed byte count
  GET  /api/history      alias of /api/status (UI auto-refresh)
  POST /api/forensics    {"ticks":[...],"k":N} -> per-tick trace, first fault,
                         reload state/changed bytes, restored entry state
  POST /api/sign         {"ticks":[...],"k":N} -> minimal-drop solution,
                         committed to the ledger and to the live state
  POST /api/reset        reset the tracker to the initial state

Every request is served within about a second.  The compiled worker, which is
the only process that loads the tracker library, runs under RLIMIT_AS = 64 MiB
and RLIMIT_CPU = 1 s and each call is capped at 300 ms.
"""

import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from store import BadInput, Desk, Rejected  # noqa: E402

ROOT = os.path.dirname(HERE)
DESK = Desk(ROOT)
MAX_BODY = 64 * 1024
STATIC = os.path.join(HERE, "static")


class Handler(BaseHTTPRequestHandler):
    server_version = "tracker-desk/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, payload, ctype="application/json"):
        if isinstance(payload, (dict, list)):
            body = json.dumps(payload, ensure_ascii=False).encode()
        elif isinstance(payload, str):
            body = payload.encode()
        else:
            body = payload
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise BadInput("bad content-length")
        if n > MAX_BODY:
            raise BadInput("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BadInput("body must be JSON")
        if not isinstance(obj, dict):
            raise BadInput("body must be a JSON object")
        return obj

    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as f:
                    self._send(200, f.read(), "text/html")
            elif path in ("/api/status", "/api/history"):
                self._send(200, DESK.status())
            elif path == "/api/health":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})
        except Exception:
            self._send(500, {"error": "internal",
                             "detail": traceback.format_exc(limit=2)})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            body = self._json_body()
            if path == "/api/forensics":
                out = DESK.forensics(body.get("ticks"), body.get("k"))
                self._send(200, out)
            elif path == "/api/sign":
                out = DESK.sign(body.get("ticks"), body.get("k"))
                self._send(200, out)
            elif path == "/api/reset":
                self._send(200, DESK.reset())
            else:
                self._send(404, {"error": "not found"})
        except BadInput as exc:
            self._send(400, {"accepted": False, "error": "invalid",
                             "reason": str(exc)})
        except Rejected as exc:
            self._send(409, {"accepted": False, "error": "rejected",
                             "reason": exc.reason, "detail": exc.detail})
        except Exception:
            self._send(500, {"error": "internal",
                             "detail": traceback.format_exc(limit=2)})


def main():
    host = os.environ.get("DESK_HOST", "0.0.0.0")
    port = int(os.environ.get("DESK_PORT", "8080"))
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    sys.stderr.write("desk listening on %s:%d\n" % (host, port))
    srv.serve_forever()


if __name__ == "__main__":
    main()
