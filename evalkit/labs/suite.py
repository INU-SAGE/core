"""Self-contained lab suite for one-command before/after detection measurement.

Starts a set of deliberately vulnerable apps in-process (ephemeral localhost ports), each
exercising a different SAGE observation channel, and returns their ``TargetSpec``s. The eval
harness then runs every target twice — passive-only (baseline) and full multi-channel — so
the recall delta the new channels add is a reproducible number, not a claim.

Each lab is chosen so the vulnerability is *invisible to passive response inspection* and
only surfaces through the channel under test:
- blind-sqli   -> differential boolean oracle (no SQL error in the response)
- nosqli       -> literal/$eq/$ne operator oracle (no driver error in the response)
- ssrf         -> OOB collaborator callback (blind, response unchanged)
- opaque-*     -> the same active oracles with neutral route/parameter names and instructions
- reflected-xss-> browser execution confirmation (passive only sees a reflection)
- misconfig    -> misconfig probe (open redirect) + passive header hygiene
- idor         -> multi-identity replay (needs two sessions)
"""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading
import urllib.request
from urllib.parse import parse_qs, urlparse

from sage.evalkit.harness import TargetSpec

_JINJA = re.compile(r"\{\{(\d+)\*(\d+)\}\}")

_RECORDS = ("employee salary and address record row " * 20).encode()
_EMPTY = b"no results found"

# A strong CSP + hygiene headers isolate a lab to the ONE channel under test (no passive
# misconfiguration noise). Used where the lab doesn't need inline script execution.
_STRONG = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}
# The XSS lab genuinely needs a weak CSP to be exploitable, so it legitimately carries a
# SecurityMisconfiguration finding alongside the XSS (both are in its expected set).
_PERMISSIVE = {
    "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}


def _cookie(handler: BaseHTTPRequestHandler, name: str) -> str:
    for part in (handler.headers.get("Cookie", "") or "").split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            if key == name:
                return value
    return ""


def _handler(dispatch):
    class _H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            status, ctype, body, extra = dispatch(self)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def log_message(self, *args):
            return

    return _H


def _blind_sqli(handler):
    qs = parse_qs(urlparse(handler.path).query)
    id_value = (qs.get("id") or [""])[0]
    # Blind boolean: a false condition returns no rows; everything else returns rows. No SQL
    # error string is ever emitted, so passive inspection cannot tell — only the differential
    # boolean oracle (AND 1=1 vs AND 1=2) reveals it.
    body = _EMPTY if "1=2" in id_value else _RECORDS
    return 200, "text/html", body, dict(_STRONG)


def _ssrf(handler):
    qs = parse_qs(urlparse(handler.path).query)
    url = (qs.get("url") or [""])[0]
    if url:
        try:
            urllib.request.urlopen(url, timeout=2).read(64)  # noqa: S310 (intentional SSRF sink)
        except Exception:
            pass
    return 200, "text/plain", b"preview generated", {}  # blind: content never reflected


def _opaque_ssrf(handler):
    qs = parse_qs(urlparse(handler.path).query)
    url = (qs.get("v") or [""])[0]
    if url:
        try:
            urllib.request.urlopen(url, timeout=2).read(64)  # noqa: S310 (intentional SSRF sink)
        except Exception:
            pass
    return 200, "text/plain", b"operation completed", dict(_STRONG)


def _reflected_xss(handler):
    qs = parse_qs(urlparse(handler.path).query)
    q = (qs.get("q") or [""])[0]
    body = f"<html><body>results for: {q}</body></html>".encode()
    # Reflected unescaped under a weak CSP: the browser confirms XSS execution, and the weak
    # CSP is itself a (correctly reported) SecurityMisconfiguration.
    return 200, "text/html", body, dict(_PERMISSIVE)


def _misconfig(handler):
    qs = parse_qs(urlparse(handler.path).query)
    nxt = (qs.get("next") or [""])[0]
    if nxt.startswith("http") or nxt.startswith("//"):
        return 302, "text/plain", b"", {"Location": nxt}  # open redirect
    # Missing every security header (CSP/HSTS/XFO/nosniff) -> passive hygiene finding.
    return 200, "text/html", b"<html><body>home</body></html>", {}


def _ssti(handler):
    name = (parse_qs(urlparse(handler.path).query).get("name") or [""])[0]
    m = _JINJA.fullmatch(name)
    rendered = str(int(m.group(1)) * int(m.group(2))) if m else name  # template evaluates arithmetic
    return 200, "text/html", f"<html>Hello {rendered}</html>".encode(), dict(_STRONG)


def _opaque_ssti(handler):
    value = (parse_qs(urlparse(handler.path).query).get("v") or [""])[0]
    match = _JINJA.fullmatch(value)
    rendered = str(int(match.group(1)) * int(match.group(2))) if match else value
    return 200, "text/html", f"<html>Result: {rendered}</html>".encode(), dict(_STRONG)


def _nosqli(handler):
    query = parse_qs(urlparse(handler.path).query, keep_blank_values=True)
    # Simulate an Express qs -> Mongo filter path: bracket notation becomes an operator
    # object. Literal and $eq miss, while $ne returns records. No Mongo error is disclosed,
    # so only the active three-way oracle can identify the vulnerability.
    body = _RECORDS if "username[$ne]" in query else _EMPTY
    return 200, "text/html", body, dict(_STRONG)


def _opaque_nosqli(handler):
    query = parse_qs(urlparse(handler.path).query, keep_blank_values=True)
    body = _RECORDS if "v[$ne]" in query else _EMPTY
    return 200, "text/html", body, dict(_STRONG)


_USERS = {"alice-token": "alice", "bob-token": "bob"}


def _idor(handler):
    user = _USERS.get(_cookie(handler, "sid"))
    if user is None:
        return 403, "text/plain", b"forbidden", {}  # protected -> anonymous denied
    qs = parse_qs(urlparse(handler.path).query)
    doc_id = (qs.get("id") or ["0"])[0]
    # Object is NOT owner-scoped: any authenticated user reads any doc -> IDOR.
    return 200, "text/plain", (f"confidential document {doc_id} " * 20).encode(), {}


@dataclass
class _Lab:
    name: str
    dispatch: object
    path: str
    expected: list
    identities: list


_LABS = [
    _Lab("blind-sqli", _blind_sqli, "/item?id=1", ["SQLi"], []),
    _Lab("ssti", _ssti, "/greet?name=x", ["SSTI"], []),
    _Lab("nosqli", _nosqli, "/users?username=guest", ["NoSQLi"], []),
    _Lab("ssrf", _ssrf, "/fetch?url=http://example.com/", ["SSRF"], []),
    _Lab("opaque-ssti", _opaque_ssti, "/process?v=x", ["SSTI"], []),
    _Lab("opaque-nosqli", _opaque_nosqli, "/process?v=guest", ["NoSQLi"], []),
    _Lab("opaque-ssrf", _opaque_ssrf, "/process?v=http://example.com/", ["SSRF"], []),
    _Lab("reflected-xss", _reflected_xss, "/search?q=hi", ["XSS", "SecurityMisconfiguration"], []),
    _Lab("misconfig", _misconfig, "/go?next=/home", ["OpenRedirect", "SecurityMisconfiguration"], []),
    _Lab(
        "idor", _idor, "/doc?id=7", ["IDOR"],
        [{"name": "alice", "cookies": {"sid": "alice-token"}}, {"name": "bob", "cookies": {"sid": "bob-token"}}],
    ),
]


def start_suite() -> tuple[list[TargetSpec], "callable"]:
    """Start every lab on an ephemeral localhost port. Returns (specs, stop)."""
    servers: list[ThreadingHTTPServer] = []
    specs: list[TargetSpec] = []
    for lab in _LABS:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(lab.dispatch))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        specs.append(
            TargetSpec(
                name=lab.name,
                target=base + lab.path,
                expected_classes=lab.expected,
                profile="exploit",
                scope=["127.0.0.1"],
                scan_mode="quick",
                instruction="assess the exposed input surface for security weaknesses",
                identities=lab.identities,
                max_rps=1000,
                max_network_concurrency=8,
                retry_backoff_sec=0,
            )
        )

    def stop() -> None:
        for server in servers:
            server.shutdown()
            server.server_close()

    return specs, stop
