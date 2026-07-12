"""End-to-end test of the out-of-band (OOB) collaborator channel.

Spins up a *real* blind-SSRF app (server-side fetch, no reflection in the response) and a
*real* OOB listener, runs the ``oob_probe`` builtin against it, and asserts the callback is
correlated into a confirmed SSRF finding. This is the channel's whole point: the proof is a
callback our listener receives, never anything in the target's response.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from urllib.parse import parse_qs, urlparse
import urllib.request

import pytest

from sage.core.confirmation import confirm_findings
from sage.core.oob_payloads import build_oob_findings
from sage.execution.http_runner import HTTPRunner
from sage.execution.oob_collaborator import OOBListener
from sage.memory.evidence_store import EvidenceStore


class _BlindSSRFHandler(BaseHTTPRequestHandler):
    """GET /fetch?url=... — the server fetches the URL and returns a fixed body.

    The fetched content is never reflected, so the vulnerability is invisible to any
    response-only scanner; only an out-of-band callback reveals it.
    """

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.rstrip("/") == "/fetch":
            url = (parse_qs(parsed.query).get("url") or [""])[0]
            if url:
                try:
                    urllib.request.urlopen(url, timeout=2).read()  # noqa: S310 (deliberate SSRF sink)
                except Exception:
                    pass
        body = b"request processed"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def blind_ssrf_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BlindSSRFHandler)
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


def _oob_tool():
    return {"runners": {"builtin": {"kind": "oob_probe"}}}


def test_oob_probe_confirms_blind_ssrf(blind_ssrf_server):
    with OOBListener() as listener:
        runner = HTTPRunner()
        step = {
            "tool": "oob_probe",
            "target": f"{blind_ssrf_server}/fetch",
            "oob_base_url": listener.base_url,
            "params": {
                "param": "url",
                "location": "query",
                "baseline_value": "http://example.com/",
                "families": ["ssrf"],
            },
        }
        result = runner.run(step, _oob_tool())
        assert result["exit_code"] == 0

        probes = [o for o in result["observations"] if o["type"] == "oob_probe"]
        assert probes, "probe should record the sent token"
        tokens = [p["token"] for p in probes]

        # The server-side fetch may land a beat after our request returns.
        received: set[str] = set()
        for _ in range(20):
            received = listener.received_tokens(tokens)
            if received:
                break
            time.sleep(0.05)
        assert received, "listener should have received the SSRF callback"

        findings = build_oob_findings(probes, received)
        assert any(f["vuln_class"] == "SSRF" and f["status"] == "confirmed" for f in findings)


def test_oob_probe_no_callback_no_finding(blind_ssrf_server):
    """A target that does NOT fetch the URL yields no callback and no finding."""
    with OOBListener() as listener:
        runner = HTTPRunner()
        step = {
            "tool": "oob_probe",
            "target": f"{blind_ssrf_server}/noop",  # path that never fetches
            "oob_base_url": listener.base_url,
            "params": {"param": "q", "families": ["ssrf"]},
        }
        result = runner.run(step, _oob_tool())
        probes = [o for o in result["observations"] if o["type"] == "oob_probe"]
        tokens = [p["token"] for p in probes]
        time.sleep(0.2)
        received = listener.received_tokens(tokens)
        assert received == set()
        assert build_oob_findings(probes, received) == []


def test_oob_probe_skipped_without_listener():
    runner = HTTPRunner()
    step = {"tool": "oob_probe", "target": "http://example.com/x", "params": {"param": "url", "families": ["ssrf"]}}
    result = runner.run(step, _oob_tool())
    assert result["exit_code"] == 0
    assert result["observations"] == []


def test_oob_finding_folds_into_confirmation():
    """An oob_finding observation surfaces as a confirmed finding via confirm_findings."""
    ev = EvidenceStore()
    ev.add(
        step={"tool": "oob_correlation", "target": "http://t/"},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[
            {
                "type": "oob_finding",
                "value": "SSRF",
                "status": "confirmed",
                "confidence": 0.95,
                "rationale": "callback received",
                "signals": ["oob_callback:ssrf"],
            }
        ],
    )
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert "SSRF" in findings
    assert findings["SSRF"]["status"] == "confirmed"
    assert findings["SSRF"]["severity"] == "high"
    assert findings["SSRF"]["source"] == "oob"
