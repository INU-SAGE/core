"""Mass-assignment probe: confirms when a create endpoint reflects a client-set privileged field."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

from sage.core.confirmation import confirm_findings
from sage.execution.http_runner import HTTPRunner
from sage.memory.evidence_store import EvidenceStore


def _make_server(mode: str):
    """mode='vulnerable' echoes all posted fields; 'strict' only echoes the base fields;
    'isadmin_only' echoes just a boolean isAdmin, ignoring every other privileged field."""

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length", 0))
            try:
                sent = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                sent = {}
            if mode == "vulnerable":
                created = {"id": 42, **sent}  # accepts every field (Sequelize-style)
            elif mode == "isadmin_only":
                created = {"id": 42, "name": sent.get("name", ""), "email": sent.get("email", ""),
                           "isAdmin": bool(sent.get("isAdmin", False))}
            else:
                created = {"id": 42, "name": sent.get("name", ""), "email": sent.get("email", "")}
            out = json.dumps({"status": "success", "data": created}).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _run(base):
    step = {
        "tool": "mass_assignment_probe",
        "target": base,
        "params": {"method": "POST", "url": f"{base}/api/Users", "json_template": {"name": "n", "email": "a@b.c"}},
    }
    return HTTPRunner().run(step, {"runners": {"builtin": {"kind": "mass_assignment_probe"}}})


def _findings(result):
    return {(o["type"], o["value"]) for o in result["observations"]}


def test_vulnerable_endpoint_confirms_mass_assignment():
    server, base = _make_server("vulnerable")
    try:
        result = _run(base)
        assert ("diff_finding", "MassAssignment") in _findings(result)
        assert result["poc_evidence"]["accepted_fields"]  # e.g. role/status/...
        ev = EvidenceStore()
        step = {"tool": "mass_assignment_probe", "target": base, "params": {}}
        ev.add(step=step, result=result, observations=result["observations"])
        findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
        assert findings["MassAssignment"]["status"] == "confirmed"
        assert findings["MassAssignment"]["severity"] == "high"
    finally:
        server.shutdown()
        server.server_close()


def test_strict_endpoint_does_not_false_positive():
    server, base = _make_server("strict")
    try:
        result = _run(base)
        # server strips unknown fields -> no privileged marker reflected -> no finding
        assert ("diff_finding", "MassAssignment") not in _findings(result)
    finally:
        server.shutdown()
        server.server_close()


def test_boolean_isadmin_field_confirms_mass_assignment():
    server, base = _make_server("isadmin_only")
    try:
        result = _run(base)
        assert ("diff_finding", "MassAssignment") in _findings(result)
        assert result["poc_evidence"]["accepted_fields"] == ["isAdmin"]
    finally:
        server.shutdown()
        server.server_close()


def test_no_base_body_is_skipped():
    server, base = _make_server("vulnerable")
    try:
        step = {"tool": "mass_assignment_probe", "target": base, "params": {"method": "POST", "url": f"{base}/api/Users"}}
        result = HTTPRunner().run(step, {"runners": {"builtin": {"kind": "mass_assignment_probe"}}})
        assert [o["type"] for o in result["observations"]] == ["probe_declined"]
        assert "skipped" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()
