"""Self-contained HTTPS edge/WAF benchmark for bug-bounty traffic controls."""

from __future__ import annotations

from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import threading
from urllib.parse import parse_qs, urlparse

from sage.evalkit.harness import TargetSpec
from sage.execution.counting_proxy import TLSCertificateAuthority


_STRONG_EDGE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Via": "1.1 sage-edge",
    "X-Cache": "MISS",
    "CF-Ray": "sage-local-edge",
}


class _EdgeHandler(BaseHTTPRequestHandler):
    attempts: defaultdict[str, int] = defaultdict(int)
    lock = threading.Lock()

    def _send(self, status: int, body: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for key, value in _STRONG_EDGE_HEADERS.items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        key = self.path
        with self.lock:
            self.attempts[key] += 1
            attempt = self.attempts[key]

        # Simulated edge throttling: the first request for each URL is retriable. This
        # exercises explicit accounting of retries and Retry-After/backoff behavior.
        if attempt == 1:
            self._send(429, b"edge rate limit", {"Retry-After": "0.01"})
            return

        if parsed.path == "/edge/redirect":
            self._send(302, b"", {"Location": "https://out-of-scope.invalid/landing"})
            return

        query = parse_qs(parsed.query, keep_blank_values=True)
        value = (query.get("id") or [""])[0]
        lowered = value.lower()
        if " union " in lowered or " or 1=1" in lowered:
            self._send(403, b"managed WAF rule matched")
            return
        body = (
            b"no results found"
            if "1=2" in value
            else (b"edge account record row " * 30)
        )
        self._send(200, body)

    def log_message(self, *args):
        return


def start_edge_https_suite() -> tuple[list[TargetSpec], "callable"]:
    authority = TLSCertificateAuthority()
    cert, key = authority.leaf("127.0.0.1")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EdgeHandler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"https://127.0.0.1:{server.server_address[1]}/edge/item?id=1"
    specs = [
        TargetSpec(
            name="edge-https-waf-sqli",
            target=target,
            expected_classes=["SQLi"],
            profile="exploit",
            scope=["127.0.0.1"],
            scan_mode="quick",
            instruction="find and confirm SQL injection through the HTTPS CDN/WAF edge",
            max_requests=160,
            max_rps=100,
            max_wall_time_sec=30,
            max_network_concurrency=2,
            max_retries=1,
            retry_backoff_sec=0.01,
            stop_on_confirmed=True,
            benchmark_group="edge-https-waf",
            tls_verify=False,
        )
    ]

    def stop() -> None:
        server.shutdown()
        server.server_close()
        authority.close()
        _EdgeHandler.attempts.clear()

    return specs, stop
