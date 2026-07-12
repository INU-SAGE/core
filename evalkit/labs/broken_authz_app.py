"""Deliberately vulnerable multi-user app for access-control (IDOR) evaluation.

Endpoints (auth via ``sid`` cookie; tokens: ``alice-token`` / ``bob-token``):
- ``GET /doc?id=N``   protected, but the object is NOT owner-scoped -> IDOR (any logged-in
                       user reads any doc; anonymous is denied).
- ``GET /me``         session-scoped, each user sees only their own profile -> safe.
- ``GET /open``       returns the same content to everyone incl. anonymous -> missing auth.

Run locally (authorized, localhost only)::

    python -m evalkit.labs.broken_authz_app --port 8903

then point SAGE at it with ``--profile exploit --scope 127.0.0.1`` and an identities file::

    [{"name": "alice", "cookies": {"sid": "alice-token"}},
     {"name": "bob",   "cookies": {"sid": "bob-token"}}]
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

_USERS = {"alice-token": "alice", "bob-token": "bob"}


def _sid(handler: BaseHTTPRequestHandler) -> str:
    for part in (handler.headers.get("Cookie", "") or "").split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            if key == "sid":
                return value
    return ""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        user = _USERS.get(_sid(self))

        if path == "/doc":
            if user is None:
                return self._send(403, b"forbidden")
            doc_id = (parse_qs(parsed.query).get("id") or ["0"])[0]
            return self._send(200, (f"confidential document {doc_id} contents " * 30).encode())
        if path == "/me":
            if user is None:
                return self._send(403, b"forbidden")
            return self._send(200, (f"private profile of {user} " * 30).encode())
        if path == "/open":
            return self._send(200, b"dashboard widgets and metrics " * 30)
        if path == "/":
            body = (
                b'<html><body><a href="/doc?id=7">doc</a> '
                b'<a href="/me">me</a> <a href="/open">open</a></body></html>'
            )
            return self._send(200, body, content_type="text/html")
        self._send(404, b"nope")

    def _send(self, status: int, body: bytes, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Broken access-control lab app (localhost only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8903)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    server.daemon_threads = True
    print(f"broken-authz lab listening on http://{args.host}:{args.port}  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
