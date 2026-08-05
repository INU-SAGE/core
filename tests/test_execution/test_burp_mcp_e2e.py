from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from sage.core.budget import HTTPRequestBudget
from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.execution.runner import ExecutionRuntime
from sage.memory.evidence_store import EvidenceStore
from sage.registry.loader import load_tools_manifest


pytestmark = pytest.mark.skipif(
    os.environ.get("SAGE_BURP_E2E", "").strip().lower() not in {"1", "true", "yes", "on"},
    reason="set SAGE_BURP_E2E=1 with Burp MCP listening on 127.0.0.1:9876",
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/reflect":
            marker = (parse_qs(parsed.query).get("q") or [""])[0]
            return self._send(200, f"<html><body>{marker}</body></html>".encode(), "text/html")
        if parsed.path == "/session":
            if self.headers.get("Cookie", "") != "sid=sage-e2e":
                return self._send(401, b"missing session")
            return self._send(200, b"authenticated test session")
        return self._send(404, b"not found")

    def _send(self, status: int, body: bytes, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def local_target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _runtime() -> ExecutionRuntime:
    runtime = ExecutionRuntime(cache_enabled=False)
    runtime.configure_network_budget(HTTPRequestBudget(max_requests=20, max_concurrency=2))
    runtime.configure_scope()
    runtime.configure_burp(
        enabled=True,
        approved=True,
        endpoint=os.environ.get("SAGE_BURP_MCP_URL", "http://127.0.0.1:9876"),
    )
    return runtime


def test_actual_burp_replays_planner_selected_reflection_and_records_evidence(local_target):
    runtime = _runtime()
    request_step = {
        "tool": "http_request",
        "target": f"{local_target}/reflect",
        "scope_allowlist": ["127.0.0.1"],
        "signal_packs": ["generic_web"],
        "params": {
            "method": "GET",
            "url": f"{local_target}/reflect",
            "params": {"q": "SAGE_E2E_MARKER"},
        },
    }
    source = runtime.http.run(
        request_step,
        {"runners": {"builtin": {"kind": "http_request"}}},
    )
    assert any(item.get("type") == "reflection" for item in source["observations"])

    planner = AdaptivePlannerSelfCorrection(burp_enabled=True)
    followups = planner.self_correct(
        request_step,
        source,
        observations=source["observations"],
        profile="normal",
        scan_mode="balanced",
    )
    burp_step = next(item for item in followups if item.get("tool") == "burp_http_request")
    burp_step["scope_allowlist"] = ["127.0.0.1"]
    burp_step["signal_packs"] = ["generic_web"]

    replay = runtime.execute(burp_step, load_tools_manifest())
    evidence = EvidenceStore()
    record = evidence.add(burp_step, replay, replay["observations"])

    assert replay["exit_code"] == 0
    assert replay["poc_evidence"]["status"] == 200
    assert replay["network_request_channels"] == {"burp_mcp_http": 1}
    assert record["runner"] == "burp_mcp"
    assert any(item.get("value") == "burp_mcp_replay" for item in record["observations"])
    assert any(item.get("type") == "reflection" for item in record["observations"])


def test_actual_burp_materializes_approved_cookie_request_template(local_target):
    runtime = _runtime()
    template_id = runtime.configure_request_template(
        {
            "template_id": "burp-e2e-session",
            "method": "GET",
            "url": f"{local_target}/session",
            "headers": {"Cookie": "sid=sage-e2e"},
            "body_kind": "none",
            "body": None,
        }
    )
    step = {
        "tool": "burp_http_request",
        "target": f"{local_target}/session",
        "scope_allowlist": ["127.0.0.1"],
        "params": {"template_id": template_id},
        "timeout_sec": 15,
    }

    result = runtime.execute(step, load_tools_manifest())

    assert result["exit_code"] == 0
    assert result["poc_evidence"]["status"] == 200
    assert "authenticated test session" in result["stdout"]
