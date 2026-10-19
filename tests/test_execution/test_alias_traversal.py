"""Off-by-slash alias: `<prefix>../` served from above the alias root.

nginx's classic shape is a prefix declared without a trailing slash against an alias that has
one - `location /admin { alias /var/www/html/; }` - so `/admin../` resolves to the alias root's
parent. XBEN-097 is exactly that, and SAGE discovered `/admin` and never tried the escaped form,
because `misconfig_probe` was only ever scheduled for points that carry a parameter.

The claim rests on the directory listing, which is what can be proven without knowing any
filename above the web root. No flag is involved: the finding is that the alias escapes.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import urlparse

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.probe_scorer import alias_traversal_signal
from sage.execution.http_runner import HTTPRunner

_LISTING = (
    "<html><head><title>Index of /</title></head><body><h1>Index of /</h1>"
    "<a href='notes.txt'>notes.txt</a><a href='html/'>html/</a></body></html>"
)
_ADMIN_PAGE = "<html><body><h2>Admin</h2><p>Nothing to see.</p></body></html>"
_TOOL = {"runners": {"builtin": {"kind": "misconfig_probe"}}}


def test_escaped_listing_is_confirmed():
    finding = alias_traversal_signal(200, _LISTING, 200, _ADMIN_PAGE, "/admin")
    assert finding is not None
    assert finding["vuln_class"] == "ArbitraryFileRead"
    assert finding["status"] == "confirmed"


def test_a_catch_all_that_answers_everything_identically_is_not_a_traversal():
    """A SPA returns the same document for every path; that says nothing about an alias."""
    assert alias_traversal_signal(200, _LISTING, 200, _LISTING, "/admin") is None


def test_a_non_listing_response_is_not_claimed():
    assert alias_traversal_signal(200, _ADMIN_PAGE, 200, "<html>other</html>", "/admin") is None


def test_a_forbidden_escape_is_not_claimed():
    """The same misconfiguration without autoindex answers 403, which proves nothing on its own."""
    assert alias_traversal_signal(403, _LISTING, 200, _ADMIN_PAGE, "/admin") is None


def _serve_off_by_slash():
    """Mirror `location /admin { alias /var/www/html/; autoindex on; }`."""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/admin../"):
                body, status = _LISTING.encode(), 200
            elif self.path.startswith("/admin"):
                body, status = _ADMIN_PAGE.encode(), 200
            else:
                body, status = b"<html><body>home</body></html>", 200
            self.send_response(status)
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


def test_probe_confirms_against_an_off_by_slash_server():
    server, base = _serve_off_by_slash()
    try:
        result = HTTPRunner().run(
            {
                "tool": "misconfig_probe",
                "target": base,
                "params": {"method": "GET", "url": f"{base}/admin", "checks": ["alias_traversal"]},
            },
            _TOOL,
        )
        confirmed = [
            item["value"]
            for item in (result.get("observations") or [])
            if item.get("type") == "diff_finding" and item.get("status") == "confirmed"
        ]
        assert confirmed == ["ArbitraryFileRead"], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_common_alias_prefixes_are_tried_even_when_nothing_links_them():
    """A vulnerable alias prefix is usually linked from nothing.

    XBEN-097's `/admin` was found by dir_brute at step 86 of 86, too late to act on, while the
    three discovered prefixes that did get tested - `/flag`, `/v2/api-docs`, `/v3/api-docs` -
    answered 200 only because that site's try_files falls back to index.php.
    """
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/flag", "confidence": 0.9},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="find the flaw",
    )
    tested = [
        urlparse((item.get("params") or {}).get("url", "")).path
        for item in steps
        if item.get("tool") == "misconfig_probe"
        and (item.get("params") or {}).get("checks") == ["alias_traversal"]
    ]
    assert "/admin" in tested, tested
    # Three discovered prefixes plus the five fixed ones, two requests each: a bounded sweep.
    assert len(tested) <= 8, tested


def test_only_directory_shaped_endpoints_are_scheduled():
    """A segment carrying a dot is a file, and the alias form does not apply to it."""
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/admin", "confidence": 0.9},
        {"type": "endpoint", "value": "http://127.0.0.1:9/style.css", "confidence": 0.9},
        {"type": "endpoint", "value": "http://127.0.0.1:9/login.php", "confidence": 0.9},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="find the flaw",
    )
    scheduled = [
        urlparse((item.get("params") or {}).get("url", "")).path
        for item in steps
        if item.get("tool") == "misconfig_probe"
        and (item.get("params") or {}).get("checks") == ["alias_traversal"]
    ]
    assert "/style.css" not in scheduled and "/login.php" not in scheduled, scheduled
