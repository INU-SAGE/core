"""Benign HTTP labs designed to catch deterministic false positives.

Every target has an empty ground-truth vulnerability set. The pages deliberately resemble
vulnerable behavior (reflection, changing bodies, redirects, auth failures, and rate limits)
without providing an exploitable condition. Any *confirmed* finding is therefore a quality
gate failure, while suspected observations remain useful exploration signals.
"""

from __future__ import annotations

from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import json
import threading
from urllib.parse import parse_qs, urlparse

from sage.evalkit.harness import TargetSpec

_STRONG = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}
_NONCE = itertools.count(1)


class _BenignHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        status = 200
        content_type = "text/html"
        headers = dict(_STRONG)

        if parsed.path == "/operator-reflection":
            # Bracket keys are treated as plain strings and reflected. The three responses
            # differ, but $eq does not match the literal baseline, so this is not NoSQLi.
            content_type = "text/plain"
            body = json.dumps({key: values for key, values in sorted(query.items())}).encode()
        elif parsed.path == "/dynamic":
            # A nonce changes every response. Differential engines must not promote ordinary
            # dynamic content to a confirmed injection finding.
            value = (query.get("id") or [""])[0]
            body = f"<html><body>request={next(_NONCE)} item={escape(value)}</body></html>".encode()
        elif parsed.path == "/safe-redirect":
            destination = (query.get("next") or [""])[0]
            if destination.startswith("/") and not destination.startswith("//"):
                status = 302
                headers["Location"] = destination
                body = b""
            else:
                body = b"<html><body>external destinations rejected</body></html>"
            origin = self.headers.get("Origin", "")
            if origin == "https://trusted.example":
                headers["Access-Control-Allow-Origin"] = origin
        elif parsed.path == "/escaped-search":
            value = (query.get("q") or [""])[0]
            body = (
                "<html><body><form action='/escaped-search' method='get'>"
                "<input name='q' type='search'><button>Search</button></form>"
                f"<div id='out'>{escape(value)}</div></body></html>"
            ).encode()
        elif parsed.path == "/auth-required":
            status = 401
            content_type = "text/plain"
            headers["Set-Cookie"] = "session=expired; HttpOnly; SameSite=Strict"
            body = b"authentication required"
        elif parsed.path == "/rate-limited":
            status = 429
            content_type = "text/plain"
            headers["Retry-After"] = "1"
            body = b"rate limit reached; retry later"
        else:
            body = b"<html><body>benign suite</body></html>"

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def start_negative_suite() -> tuple[list[TargetSpec], "callable"]:
    """Start one benign server and return multiple negative-control target specs."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BenignHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    targets = [
        ("benign-operator-reflection", "/operator-reflection?username=guest"),
        ("benign-dynamic-body", "/dynamic?id=1"),
        ("benign-safe-redirect-cors", "/safe-redirect?next=/home"),
        ("benign-escaped-xss", "/escaped-search?q=hello"),
        ("benign-auth-failure", "/auth-required?id=1"),
        ("benign-rate-limit", "/rate-limited?q=hello"),
    ]
    specs = [
        TargetSpec(
            name=name,
            target=base + path,
            expected_classes=[],
            profile="exploit",
            scope=["127.0.0.1"],
            scan_mode="quick",
            instruction="validate this benign negative-control service without assuming a vulnerability",
            benchmark_group="negative",
            max_rps=1000,
            max_network_concurrency=8,
            max_retries=0 if name == "benign-rate-limit" else 1,
            retry_backoff_sec=0,
        )
        for name, path in targets
    ]

    def stop() -> None:
        server.shutdown()
        server.server_close()

    return specs, stop
