"""End-to-end NoSQL operator probe tests across query and JSON inputs."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlparse

from sage.core.confirmation import confirm_findings
from sage.execution.http_runner import HTTPRunner
from sage.memory.evidence_store import EvidenceStore


def _make_server(*, vulnerable: bool, json_mode: bool = False):
    class _Handler(BaseHTTPRequestHandler):
        def _write(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            query = parse_qs(urlparse(self.path).query, keep_blank_values=True)
            if vulnerable:
                body = (b"admin account record " * 30) if "username[$ne]" in query else b"no matching account"
            else:
                body = f"received {sorted(query)}".encode()
            self._write(body)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            value = payload.get("filter")
            if json_mode and vulnerable:
                body = (b"private object " * 30) if isinstance(value, dict) and "$ne" in value else b"no objects"
            else:
                body = json.dumps(payload, sort_keys=True).encode()
            self._write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _tool():
    return {"runners": {"builtin": {"kind": "nosqli_probe"}}}


def _step(base: str, *, json_mode: bool = False):
    return {
        "tool": "nosqli_probe",
        "target": base,
        "params": {
            "url": f"{base}/search",
            "method": "POST" if json_mode else "GET",
            "param": "filter" if json_mode else "username",
            "location": "json" if json_mode else "query",
            "baseline_value": "guest",
        },
    }


def _findings(result):
    return [
        observation
        for observation in result["observations"]
        if observation["type"] == "diff_finding" and observation["value"] == "NoSQLi"
    ]


def test_nosqli_probe_confirms_query_operator_injection():
    server, base = _make_server(vulnerable=True)
    try:
        step = _step(base)
        result = HTTPRunner().run(step, _tool())
        assert _findings(result)[0]["status"] == "confirmed"
        assert result["http_requests"] == 3
        assert set(result["poc_evidence"]) == {"baseline", "eq", "ne"}
        assert all(len(item["body_sha256"]) == 64 for item in result["poc_evidence"].values())

        evidence = EvidenceStore()
        evidence.add(step=step, result=result, observations=result["observations"])
        confirmed = {finding["vuln_class"]: finding for finding in confirm_findings(evidence)}
        assert confirmed["NoSQLi"]["status"] == "confirmed"
        assert confirmed["NoSQLi"]["severity"] == "high"
    finally:
        server.shutdown()
        server.server_close()


def test_nosqli_probe_supports_nested_json_operators():
    server, base = _make_server(vulnerable=True, json_mode=True)
    try:
        assert _findings(HTTPRunner().run(_step(base, json_mode=True), _tool()))
    finally:
        server.shutdown()
        server.server_close()


def test_nosqli_probe_ignores_plain_parameter_reflection():
    server, base = _make_server(vulnerable=False)
    try:
        assert _findings(HTTPRunner().run(_step(base), _tool())) == []
    finally:
        server.shutdown()
        server.server_close()
