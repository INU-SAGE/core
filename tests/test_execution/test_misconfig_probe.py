"""End-to-end misconfig probe against a real app that is open-redirect + CORS + CRLF vulnerable."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from sage.core.confirmation import confirm_findings
from sage.execution.http_runner import HTTPRunner
from sage.memory.evidence_store import EvidenceStore


class _VulnHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/gateway-error":
            self.send_response(502)
            self.end_headers()
            self.wfile.write(self.headers.get("Host", "").encode())
            return
        qs = parse_qs(parsed.query)
        nxt = (qs.get("next") or [""])[0]

        # CRLF: reflect the raw param into a header (server splits on CR/LF if present).
        crlf_headers = ""
        if "\r\n" in nxt or "\nX-Sage-Crlf" in nxt:
            crlf_headers = "X-Sage-Crlf: injected\r\n"

        # Open redirect: 302 straight to the attacker-controlled next value.
        if nxt.startswith("http") or nxt.startswith("//"):
            raw = f"HTTP/1.0 302 Found\r\nLocation: {nxt}\r\n{crlf_headers}Content-Length: 0\r\n\r\n"
            self.wfile.write(raw.encode("latin-1", "ignore"))
            return

        # Host header injection: reflect the Host into an absolute link (reset-password style).
        host = self.headers.get("Host", "")
        body = f'<a href="http://{host}/reset">reset</a>'.encode()

        # CORS: reflect the Origin with credentials.
        origin = self.headers.get("Origin", "")
        extra = ""
        if origin:
            extra = f"Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
        raw = f"HTTP/1.0 200 OK\r\n{extra}{crlf_headers}Content-Type: text/html\r\nContent-Length: {len(body)}\r\n\r\n"
        self.wfile.write(raw.encode("latin-1", "ignore") + body)

    def log_message(self, *args):
        return


@pytest.fixture()
def vuln_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _tool():
    return {"runners": {"builtin": {"kind": "misconfig_probe"}}}


def test_misconfig_probe_detects_open_redirect_and_cors(vuln_server):
    runner = HTTPRunner()
    step = {
        "tool": "misconfig_probe",
        "target": f"{vuln_server}/go?next=%2Fhome&mode=basic",
        "params": {"param": "next", "location": "query", "baseline_value": "/home", "checks": ["open_redirect", "cors"]},
    }
    result = runner.run(step, _tool())
    assert result["exit_code"] == 0
    classes = {o["value"] for o in result["observations"] if o["type"] == "diff_finding"}
    assert "OpenRedirect" in classes
    assert "CORSMisconfiguration" in classes

    ev = EvidenceStore()
    ev.add(step=step, result=result, observations=result["observations"])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert findings["OpenRedirect"]["status"] == "confirmed"
    assert findings["CORSMisconfiguration"]["severity"] == "medium"


def test_misconfig_probe_detects_host_header_injection(vuln_server):
    runner = HTTPRunner()
    step = {
        "tool": "misconfig_probe",
        "target": f"{vuln_server}/go",
        "params": {"param": "next", "baseline_value": "/home", "checks": ["host_header"]},
    }
    result = runner.run(step, _tool())
    classes = {o["value"] for o in result["observations"] if o["type"] == "diff_finding"}
    assert "HostHeaderInjection" in classes

    ev = EvidenceStore()
    ev.add(step=step, result=result, observations=result["observations"])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert findings["HostHeaderInjection"]["status"] == "confirmed"


def test_misconfig_probe_ignores_gateway_error_host_reflection(vuln_server):
    step = {
        "tool": "misconfig_probe",
        "target": f"{vuln_server}/gateway-error",
        "params": {"checks": ["host_header"]},
    }
    result = HTTPRunner().run(step, _tool())
    assert result["exit_code"] == 0
    assert not [o for o in result["observations"] if o["type"] == "diff_finding"]


def test_misconfig_probe_no_finding_on_unused_param(vuln_server):
    # The app only acts on 'next'; probing an ignored param 'q' yields no redirect/CRLF signal.
    runner = HTTPRunner()
    step = {
        "tool": "misconfig_probe",
        "target": f"{vuln_server}/go",
        "params": {"param": "q", "baseline_value": "safe", "checks": ["open_redirect", "crlf"]},
    }
    result = runner.run(step, _tool())
    classes = {o["value"] for o in result["observations"] if o["type"] == "diff_finding"}
    assert "OpenRedirect" not in classes
    assert "CRLFInjection" not in classes
