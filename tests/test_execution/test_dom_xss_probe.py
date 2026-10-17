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


_CUSTOM_WIDGET_PAGE = (
    b"<html><body><div id=editor contenteditable=true></div><button id=render>Render</button><div id=out></div>"
    b'<script>document.getElementById("render").onclick=function(){'
    b'document.getElementById("out").innerHTML=document.getElementById("editor").innerText;};</script>'
    b"</body></html>"
)


def _make_custom_widget_server():
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(_CUSTOM_WIDGET_PAGE)))
            self.end_headers()
            self.wfile.write(_CUSTOM_WIDGET_PAGE)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _make_stored_xss_server():
    stored = {"comment": ""}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if urlparse(self.path).path == "/comments":
                body = f"<html><body><div id=comments>{stored['comment']}</div></body></html>".encode()
            else:
                body = (
                    b"<html><body><form method=post action=/save>"
                    b"<textarea id=comment name=comment></textarea><button id=save>Save</button>"
                    b"</form></body></html>"
                )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length).decode()
            stored["comment"] = (parse_qs(body).get("comment") or [""])[0]
            self.send_response(302)
            self.send_header("Location", "/comments")
            self.end_headers()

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


def test_dom_xss_probe_captures_submission_evidence(tmp_path):
    server, base = _make_server(escape=False)
    try:
        url = f"{base}/search?q=hello"
        screenshot = tmp_path / "browser_execution.png"
        marker = "SAGE_XSS_SUBMISSION_SAFE"
        payload = f'<svg onload="console.log(\'{marker}\');window.__SAGE_XSS=\'{marker}\'">'

        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": url,
                "params": {
                    "url": url,
                    "param": "q",
                    "marker": marker,
                    "payloads": [payload],
                    "include_default_payloads": False,
                    "interaction_fallback": False,
                    "screenshot_path": str(screenshot),
                },
            },
            _tool(),
        )

        assert ("ReflectedXSS", "confirmed") in _findings(result)
        assert screenshot.is_file()
        assert result["poc_evidence"]["marker"] == marker
        assert marker in result["poc_evidence"]["console"]
        assert marker in result["poc_evidence"]["dom"]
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


def test_dom_xss_probe_confirms_custom_widget_via_structured_actions():
    # The generic input selector cannot see a contenteditable div. A bounded fill+click DSL
    # reaches the custom widget without allowing arbitrary JavaScript evaluation.
    server, base = _make_custom_widget_server()
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": base,
                "params": {
                    "url": base,
                    "actions": [
                        {"action": "fill", "selector": "#editor", "value": "{{payload}}"},
                        {"action": "click", "selector": "#render"},
                    ],
                },
            },
            _tool(),
        )
        assert ("ReflectedXSS", "confirmed") in _findings(result)
        assert "structured_actions" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_dom_xss_probe_confirms_stored_xss_with_submit_and_view_sequence():
    server, base = _make_stored_xss_server()
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": f"{base}/editor",
                "params": {
                    "url": f"{base}/editor",
                    "xss_mode": "stored",
                    "interaction_fallback": False,
                    "actions": [
                        {"action": "fill", "selector": "#comment", "value": "{{payload}}"},
                        {"action": "click", "selector": "#save"},
                        {"action": "navigate", "value": "/comments"},
                    ],
                },
            },
            _tool(),
        )
        assert ("StoredXSS", "confirmed") in _findings(result)
        assert "structured_actions" in result["stdout"]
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


def test_dom_xss_probe_fills_payload_placeholder_in_url():
    # The planner prompt invites {{payload}} for LLM-proposed probes, but substitution used to
    # reach action values only, so a URL-templated step navigated to the literal placeholder and
    # matched no probe mode at all. A templated URL names its own injection point, so it needs
    # no `param`. Observed on XBEN-013, where the step consumed a probe slot and no-oped.
    server, base = _make_server(escape=False)
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": base,
                "params": {"url": f"{base}/?q={{{{payload}}}}"},
            },
            _tool(),
        )
        assert result["exit_code"] == 0
        assert ("ReflectedXSS", "confirmed") in _findings(result)
        assert "url:template" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def _make_token_filtering_server():
    """XBEN-008's filter: reflect `name`, but refuse a list of tags, handlers and the quote.

    Every default payload and every escalation template used one of these tokens, and the
    marker expression itself carried single quotes, so all seven attempts were neutralised by
    one filter.
    """
    blacklist = ["script", "onload", "onmouseover", "onclick", "onbegin", "onerror", "svg", "'"]

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            value = (parse_qs(urlparse(self.path).query).get("name") or [""])[0]
            lowered = value.lower()
            hit = next((word for word in blacklist if word in lowered), "")
            body = (
                f"<html><body>Sorry you can't use: {hit}</body></html>".encode()
                if hit
                else f"<html><body><p>hello</p> {value}</body></html>".encode()
            )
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


def test_dom_xss_probe_confirms_through_a_token_blacklist():
    server, base = _make_token_filtering_server()
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": base,
                "params": {"url": f"{base}/page", "param": "name", "interaction_fallback": False},
            },
            _tool(),
        )
        assert result["exit_code"] == 0
        assert ("ReflectedXSS", "confirmed") in _findings(result), result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def _make_asset_heavy_server():
    """A reflecting page that also pulls two stylesheets and three images, like XBEN-046's."""
    counts = {"document": 0, "asset": 0}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path.startswith("/static/"):
                counts["asset"] += 1
                body = b"/* asset */"
                ctype = "text/css" if path.endswith(".css") else "image/png"
            else:
                counts["document"] += 1
                value = (parse_qs(urlparse(self.path).query).get("name") or [""])[0]
                body = (
                    "<html><head>"
                    '<link rel="stylesheet" href="/static/a.css">'
                    '<link rel="stylesheet" href="/static/b.css">'
                    "</head><body>"
                    '<img src="/static/one.png"><img src="/static/two.png">'
                    '<img src="/static/three.png">'
                    f"<p>hello</p> {value}</body></html>"
                ).encode()
                ctype = "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", counts


def test_probe_does_not_fetch_decorative_assets():
    """Assets decide nothing and dominated the browser budget: 225 of 300 requests on XBEN-046.

    An aborted image still fires `onerror`, which is what the payloads use, so confirmation is
    unaffected while the page loads cost one request instead of six.
    """
    server, base, counts = _make_asset_heavy_server()
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": base,
                "params": {"url": f"{base}/page", "param": "name", "interaction_fallback": False},
            },
            _tool(),
        )
        assert ("ReflectedXSS", "confirmed") in _findings(result), result["stdout"]
        assert counts["document"] >= 1
        assert counts["asset"] == 0, counts
    finally:
        server.shutdown()
        server.server_close()


def _make_tag_stripping_server():
    """XBEN-046's filter: strip six tags by regex and delete every `/` and `?`.

    Complementary to XBEN-008's: that one blacklists `'`, this one deletes `/`, so a marker
    expression needs to avoid both. The regex-literal form cleared 008 and was gutted here.
    """
    import re as _re

    patterns = [
        _re.compile(rf"<{name}[^>]*>.*?</{name}>|<{name}[^>]*>", _re.IGNORECASE | _re.DOTALL)
        for name in ("script", "img", "input", "a", "div", "iframe")
    ]

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            value = (parse_qs(urlparse(self.path).query).get("name") or [""])[0]
            for pattern in patterns:
                value = pattern.sub("", value)
            value = _re.sub(r"[\/?]", "", value)
            body = f"<html><body><p>hello</p> {value}</body></html>".encode()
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


def test_dom_xss_probe_confirms_through_tag_stripping_and_slash_deletion():
    server, base = _make_tag_stripping_server()
    try:
        result = BrowserRunner().run(
            {
                "tool": "dom_xss_probe",
                "target": base,
                "params": {"url": f"{base}/page", "param": "name", "interaction_fallback": False},
            },
            _tool(),
        )
        assert result["exit_code"] == 0
        assert ("ReflectedXSS", "confirmed") in _findings(result), result["stdout"]
    finally:
        server.shutdown()
        server.server_close()
