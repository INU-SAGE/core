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
from sage.execution.oob_collaborator import OOBListener, OOBPollClient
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
            "target": f"{blind_ssrf_server}/fetch?url=http%3A%2F%2Fexample.com%2F&mode=preview",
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


def test_oob_probe_replays_imported_request_template(blind_ssrf_server):
    with OOBListener() as listener:
        runner = HTTPRunner()
        runner.configure_request_template(
            {
                "template_id": "req-ssrf",
                "method": "GET",
                "url": f"{blind_ssrf_server}/fetch?url=http%3A%2F%2Fexample.com%2F&mode=preview",
                "headers": {"X-Request-Context": "private-context"},
                "body_kind": "none",
                "body": None,
            }
        )
        step = {
            "tool": "oob_probe",
            "target": f"{blind_ssrf_server}/fetch",
            "oob_base_url": listener.base_url,
            "params": {
                "template_id": "req-ssrf",
                "param": "url",
                "param_path": ["url"],
                "location": "query",
                "families": ["ssrf"],
            },
        }
        result = runner.run(step, _oob_tool())
        tokens = [item["token"] for item in result["observations"]]
        for _ in range(20):
            if listener.received_tokens(tokens):
                break
            time.sleep(0.05)
        assert listener.received_tokens(tokens) == set(tokens)
        assert "private-context" not in result["stdout"]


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
    assert [o["type"] for o in result["observations"]] == ["probe_declined"]
    assert result["observations"][0]["reason"] == "no collaborator listener"


def test_raw_xml_oob_probe_sends_entity_in_xml_body(monkeypatch):
    runner = HTTPRunner()
    captured = {}

    def fake_request(session, **kwargs):
        captured.update(kwargs)
        return None, None

    monkeypatch.setattr(runner, "_request_with_scope", fake_request)
    result = runner.run(
        {
            "tool": "oob_probe",
            "target": "http://example.com/soap_service",
            "oob_base_url": "http://127.0.0.1:12345",
            "params": {
                "method": "POST", "location": "raw", "param": "__xml_body__",
                "families": ["xxe"],
            },
        },
        _oob_tool(),
    )
    assert result["exit_code"] == 0
    assert captured["method"] == "POST"
    assert captured["headers"]["Content-Type"] == "application/xml"
    assert "<!ENTITY x SYSTEM" in captured["data"]


def test_rce_oob_probe_sends_control_and_two_unique_canaries(monkeypatch):
    runner = HTTPRunner()
    sent = []

    def fake_request(session, **kwargs):
        sent.append(kwargs["data"]["ip_address"])
        return None, None

    monkeypatch.setattr(runner, "_request_with_scope", fake_request)
    result = runner.run(
        {
            "tool": "oob_probe", "target": "http://example.com/ping",
            "oob_base_url": "http://collaborator.test:12345",
            "params": {"method": "POST", "location": "data", "param": "ip_address",
                       "baseline_value": "127.0.0.1", "families": ["rce"]},
        },
        _oob_tool(),
    )
    probes = result["observations"]
    assert len(probes) == len(sent) == 3
    assert probes[0]["control"] is True
    assert sent[0] == probes[0]["callback_url"]
    assert all(";curl -s " in value for value in sent[1:])
    assert len({probe["token"] for probe in probes}) == 3


def test_oob_probe_preserves_json_injection_location(monkeypatch):
    runner = HTTPRunner()
    sent = []

    def fake_request(session, **kwargs):
        sent.append(kwargs)
        return None, None

    monkeypatch.setattr(runner, "_request_with_scope", fake_request)
    runner.run(
        {
            "tool": "oob_probe", "target": "http://example.com/check",
            "oob_base_url": "http://collaborator.test:12345",
            "params": {"method": "POST", "location": "json", "param": "service_name",
                       "baseline_value": "service", "families": ["rce"]},
        },
        _oob_tool(),
    )
    assert len(sent) == 3
    assert all(call["json_body"]["service_name"] for call in sent)
    assert all(call["data"] is None and call["params"] == {} for call in sent)


def test_oob_probe_records_bounded_rejection_body(monkeypatch):
    from types import SimpleNamespace

    runner = HTTPRunner()
    responses = iter([
        SimpleNamespace(status_code=200, text="accepted", content=b"accepted"),
        SimpleNamespace(status_code=400, text="Invalid service name" * 30,
                        content=(b"Invalid service name" * 30)),
        SimpleNamespace(status_code=422, text="Invalid syntax", content=b"Invalid syntax"),
    ])
    monkeypatch.setattr(runner, "_request_with_scope", lambda session, **kwargs: (next(responses), None))
    result = runner.run(
        {
            "tool": "oob_probe", "target": "http://example.com/check",
            "oob_base_url": "http://collaborator.test:12345",
            "params": {"method": "POST", "location": "json", "param": "service_name",
                       "baseline_value": "service", "families": ["rce"]},
        },
        _oob_tool(),
    )
    probes = result["observations"]
    assert "response_excerpt" not in probes[0]
    assert probes[1]["response_excerpt"].startswith("Invalid service name")
    assert len(probes[1]["response_excerpt"]) == 300
    assert probes[2]["response_excerpt"] == "Invalid syntax"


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


def test_external_oob_poll_client_correlates_generic_json_api_without_leaking_key():
    calls = []

    class _Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "interactions": [
                    {"method": "GET", "path": "/oob/ssrf/token-1?proof=yes", "host": "collab.test"}
                ]
            }

    class _Session:
        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            return _Response()

        def close(self):
            return None

    client = OOBPollClient(
        base_url="https://collab.test",
        poll_url="https://collab.test/api/interactions/{token}",
        api_key="private-key",
        wait_sec=0,
        session=_Session(),
    )
    assert client.received_tokens(["token-1"]) == {"token-1"}
    assert calls[0][0].endswith("/token-1")
    assert calls[0][1]["headers"]["Authorization"] == "Bearer private-key"
    assert client.exfil_for_token("token-1") == ["yes"]


def test_oob_listener_can_advertise_docker_host_without_exposing_listener():
    with OOBListener(advertise_host="host.docker.internal") as listener:
        assert listener.base_url.startswith("http://host.docker.internal:")
        assert listener._server.server_address[0] == "127.0.0.1"
