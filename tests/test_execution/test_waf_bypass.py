"""Integration: differential probe escalates past a WAF to confirm SQLi.

A naive keyword WAF blocks the raw ``UNION SELECT`` payload (so the diff engine sees nothing);
the WAF-bypass escalation proposes a comment-obfuscated variant that slips past and reaches
the DB, whose error the diff engine then confirms — proving the escalation raises recall.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from sage.execution.http_runner import HTTPRunner


class _WafHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        id_value = (parse_qs(urlparse(self.path).query).get("id") or [""])[0]
        low = id_value.lower()
        if "union" in low and "select" in low and "/**/" not in low:
            return self._send(403, b"Request blocked by Web Application Firewall")
        normalized = low.replace("/**/", "").replace(" ", "")
        if "union" in normalized:  # reached the DB parser after comment stripping
            return self._send(200, b"You have an error in your SQL syntax near ''")
        self._send(200, b"normal product listing " * 20)

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def waf_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WafHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


def _tool():
    return {"runners": {"builtin": {"kind": "differential_probe"}}}


def _sqli(result):
    return [o for o in result["observations"] if o["type"] == "diff_finding" and o["value"] == "SQLi"]


def test_without_escalation_waf_blocks_and_nothing_is_found(waf_server):
    runner = HTTPRunner()
    step = {
        "tool": "differential_probe",
        "target": f"{waf_server}/item",
        "params": {"param": "id", "baseline_value": "1", "payloads": ["1 UNION SELECT 1"]},
    }
    assert _sqli(runner.run(step, _tool())) == []


def test_waf_bypass_escalation_confirms_sqli(waf_server):
    runner = HTTPRunner()
    step = {
        "tool": "differential_probe",
        "target": f"{waf_server}/item",
        "params": {"param": "id", "baseline_value": "1", "payloads": ["1 UNION SELECT 1"], "waf_escalate": True},
    }
    result = runner.run(step, _tool())
    assert _sqli(result), "escalation should slip a bypass variant past the WAF and confirm SQLi"
    assert "waf-bypass" in result["stdout"]
