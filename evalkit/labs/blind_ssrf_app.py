"""Deliberately vulnerable blind-SSRF lab app for OOB-channel evaluation.

``GET /fetch?url=...`` makes the server fetch the supplied URL and returns a *fixed* body —
the fetched content is never reflected, so the vulnerability is invisible to any response-
only scanner. Only an out-of-band callback proves it, which is exactly what SAGE's
``oob_probe`` + collaborator listener are built to catch.

Run locally (authorized, localhost only)::

    python -m evalkit.labs.blind_ssrf_app --port 8900

then point SAGE at ``http://127.0.0.1:8900/`` with the ``exploit`` profile and
``--scope 127.0.0.1``. The landing page links to the vulnerable ``/fetch`` endpoint so the
crawler discovers it and the planner generates an OOB probe.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import urllib.request

_LANDING = (
    b"<html><body><h1>Link preview service</h1>"
    b'<p>Fetch a URL: <a href="/fetch?url=http://example.com/">/fetch?url=http://example.com/</a></p>'
    b"</body></html>"
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/fetch":
            url = (parse_qs(parsed.query).get("url") or [""])[0]
            fetched_ok = False
            if url:
                try:
                    urllib.request.urlopen(url, timeout=3).read(2048)  # noqa: S310 (intentional SSRF sink)
                    fetched_ok = True
                except Exception:
                    fetched_ok = False
            # Fixed response — never reflects the fetched content (blind).
            body = b"preview generated" if fetched_ok else b"could not generate preview"
            self._send(200, body)
            return
        self._send(200, _LANDING, content_type="text/html")

    def _send(self, status: int, body: bytes, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Blind-SSRF lab app (localhost only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8900)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), _Handler)
    server.daemon_threads = True
    print(f"blind-ssrf lab listening on http://{args.host}:{args.port}  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
