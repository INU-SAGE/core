"""End-to-end DOM/reflected XSS confirmation in a real browser.

Skips automatically when playwright/chromium is not installed, so the suite stays green in
minimal environments; where a browser is available it proves actual JS execution.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html as html_lib
import threading
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("playwright")

from sage.execution.browser_runner import BrowserRunner  # noqa: E402


def _make_server(escape: bool):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            if escape:
                q = html_lib.escape(q)
            body = f"<html><body>results for: {q}</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


_SPA_SEARCH_PAGE = (
    b"<html><body><input id=q type=search><div id=out></div>"
    b'<script>document.getElementById("q").addEventListener("keydown",function(e){'
    b'if(e.key==="Enter"){document.getElementById("out").innerHTML=e.target.value;}});</script>'
    b"</body></html>"
)


def _make_spa_search_server():
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(_SPA_SEARCH_PAGE)))
            self.end_headers()
            self.wfile.write(_SPA_SEARCH_PAGE)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _tool():
    return {"runners": {"builtin_browser": {"kind": "dom_xss_probe"}}}


def _findings(result):
    return {(o["value"], o.get("status")) for o in result["observations"] if o["type"] == "diff_finding"}


def test_dom_xss_probe_confirms_reflected_xss():
    server, base = _make_server(escape=False)
    try:
        url = f"{base}/search?q=hi"
        result = BrowserRunner().run({"tool": "dom_xss_probe", "target": url, "params": {"url": url, "param": "q"}}, _tool())
        assert result["exit_code"] == 0
        assert ("ReflectedXSS", "confirmed") in _findings(result)
    finally:
        server.shutdown()
        server.server_close()


def test_dom_xss_probe_no_finding_when_output_escaped():
    server, base = _make_server(escape=True)
    try:
        url = f"{base}/search?q=hi"
        result = BrowserRunner().run({"tool": "dom_xss_probe", "target": url, "params": {"url": url, "param": "q"}}, _tool())
        assert result["exit_code"] == 0
        assert _findings(result) == set()
    finally:
        server.shutdown()
        server.server_close()


def test_dom_xss_probe_confirms_interaction_driven_xss():
    # KEPCO/WebSquare class: no URL param; the sink is reached by typing into a search box
    # and submitting, after which client JS renders the value via innerHTML.
    server, base = _make_spa_search_server()
    try:
        url = f"{base}/"
        result = BrowserRunner().run({"tool": "dom_xss_probe", "target": url, "params": {"url": url}}, _tool())
        assert result["exit_code"] == 0
        assert ("ReflectedXSS", "confirmed") in _findings(result)
        assert "form_input" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def _make_js_string_server():
    """Reflects q into a JS string literal, unescaped — default HTML payloads do NOT execute
    here; only a context-aware breakout does."""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            body = f'<html><body><script>var q="{q}";</script></body></html>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def test_escalation_confirms_xss_that_default_payloads_miss():
    server, base = _make_js_string_server()
    try:
        url = f"{base}/s?q=hi"
        runner = BrowserRunner()
        without = runner.run({"tool": "dom_xss_probe", "target": url, "params": {"url": url, "param": "q"}}, _tool())
        assert _findings(without) == set()  # default payloads cannot break out of the JS string

        with_esc = runner.run(
            {"tool": "dom_xss_probe", "target": url, "params": {"url": url, "param": "q", "escalate": True}}, _tool()
        )
        assert ("ReflectedXSS", "confirmed") in _findings(with_esc)  # escalation raises recall
        assert "context=js_double_string" in with_esc["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_dom_xss_probe_respects_scope():
    server, base = _make_server(escape=False)
    try:
        url = f"{base}/search?q=hi"
        result = BrowserRunner().run(
            {"tool": "dom_xss_probe", "target": url, "params": {"url": url, "param": "q"}, "scope_allowlist": ["example.com"]},
            _tool(),
        )
        assert result["exit_code"] == 1
        assert result["observations"] == []
    finally:
        server.shutdown()
        server.server_close()
