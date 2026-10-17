"""Full-pipeline integration: orchestrator confirms blind SSRF via the OOB channel.

Runs the real orchestrator (exploit profile) against a real blind-SSRF app with a bootstrap
``oob_probe`` step. Exercises the executor injecting the live listener URL, the runner firing
the token-bearing payload, the orchestrator correlating the callback, and the confirmation
layer surfacing a confirmed SSRF — the whole channel end to end.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, urlparse
import urllib.request

import pytest

from sage.core.confirmation import confirm_findings
from sage.core.orchestrator import SAGECoreOrchestrator


class _BlindSSRFHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.rstrip("/") == "/fetch":
            url = (parse_qs(parsed.query).get("url") or [""])[0]
            if url:
                try:
                    urllib.request.urlopen(url, timeout=2).read()  # noqa: S310
                except Exception:
                    pass
        body = b"ok"
        self.send_response(200)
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


def test_orchestrator_confirms_blind_ssrf_end_to_end(blind_ssrf_server, tmp_path, monkeypatch):
    fetch_url = f"{blind_ssrf_server}/fetch"

    class _StubPlanner:
        _retry_count: dict = {}

        def bootstrap_plan(self, **kwargs):
            return [
                {
                    "tool": "oob_probe",
                    "target": fetch_url,
                    "params": {
                        "param": "url",
                        "location": "query",
                        "baseline_value": "http://example.com/",
                        "families": ["ssrf"],
                    },
                }
            ]

        def self_correct(self, *args, **kwargs):
            return []

        def ingest_result(self, step, result):
            return list(result.get("observations", []) or [])

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 80, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)
    monkeypatch.setattr(
        SAGECoreOrchestrator,
        "_target_root_dir",
        classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"),
    )

    orchestrator = SAGECoreOrchestrator(profile="exploit", planner=_StubPlanner())
    orchestrator.run(
        target=fetch_url,
        scope_allowlist=["127.0.0.1"],
        force=True,
    )

    findings = {f["vuln_class"]: f for f in confirm_findings(orchestrator.evidence)}
    assert "SSRF" in findings, "orchestrator should confirm blind SSRF from the OOB callback"
    assert findings["SSRF"]["status"] == "confirmed"
    assert findings["SSRF"]["source"] == "oob"


def test_correlate_oob_extracts_exfiltrated_flag():
    """The XSS-exfil correlation lifts the bot's beaconed cookie out of the callback as a
    captured secret (-> FlagCapture) and also confirms the XSS itself."""
    orch = SAGECoreOrchestrator(profile="exploit")
    orch.evidence.add(
        step={"tool": "xss_exfil_probe", "target": "http://t/"},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{
            "type": "oob_probe", "value": "xss_exfil:param",
            "token": "tok123", "family": "xss_exfil", "param": "param",
        }],
    )

    class _FakeListener:
        def received_tokens(self, tokens):
            return {t for t in tokens if t == "tok123"}

        def interactions(self):
            return []

        def exfil_for_token(self, token):
            return ["flag=DH{captured_via_bot}"] if token == "tok123" else []

    orch._correlate_oob(listener=_FakeListener(), target="http://t/")

    findings = {f["vuln_class"]: f for f in confirm_findings(orch.evidence)}
    assert findings["FlagCapture"]["status"] == "confirmed"
    assert "ReflectedXSS" in findings  # the callback also proved the XSS is weaponizable
