"""Operator-pasted cookies/headers authenticate every builtin request (headless auth scan)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

from sage.execution.http_runner import HTTPRunner


def _echo_server():
    seen = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen["cookie"] = self.headers.get("Cookie", "")
            seen["authorization"] = self.headers.get("Authorization", "")
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", seen


def _get(runner, base):
    step = {"tool": "http_request", "target": base, "params": {"method": "GET", "url": base + "/"}}
    return runner.run(step, {"runners": {"builtin": {"kind": "http_request"}}})


def test_configured_cookie_and_auth_header_are_sent_on_every_request():
    server, base, seen = _echo_server()
    try:
        runner = HTTPRunner()
        runner.configure_browser_session(
            target=base,
            cookies=[{"name": "JSESSIONID", "value": "SECRET123", "path": "/"}],
            headers={"Authorization": "Bearer tok-abc"},
        )
        _get(runner, base)
        assert "JSESSIONID=SECRET123" in seen["cookie"]
        assert seen["authorization"] == "Bearer tok-abc"
    finally:
        server.shutdown()
        server.server_close()


def test_clear_sensitive_state_removes_the_session():
    server, base, seen = _echo_server()
    try:
        runner = HTTPRunner()
        runner.configure_browser_session(
            target=base, cookies=[{"name": "JSESSIONID", "value": "SECRET123", "path": "/"}], headers={},
        )
        runner.clear_sensitive_state()
        _get(runner, base)
        assert "SECRET123" not in seen.get("cookie", "")
    finally:
        server.shutdown()
        server.server_close()
