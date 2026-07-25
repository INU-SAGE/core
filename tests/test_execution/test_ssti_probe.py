"""End-to-end SSTI probe: confirms template evaluation, ignores plain reflection."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from sage.core.confirmation import confirm_findings
from sage.execution.http_runner import HTTPRunner
from sage.memory.evidence_store import EvidenceStore

_JINJA = re.compile(r"\{\{(\d+)\*(\d+)\}\}")


def _make_server(evaluate: bool):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            name = (parse_qs(urlparse(self.path).query).get("name") or [""])[0]
            rendered = name
            if evaluate:
                m = _JINJA.fullmatch(name)
                if m:
                    rendered = str(int(m.group(1)) * int(m.group(2)))
            body = f"<html>Hello {rendered}</html>".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _tool():
    return {"runners": {"builtin": {"kind": "ssti_probe"}}}


def _step(base):
    return {
        "tool": "ssti_probe",
        "target": base,
        "params": {
            "url": f"{base}/greet?name=x&lang=en",
            "param": "name",
            "location": "query",
        },
    }


def _ssti(result):
    return [o for o in result["observations"] if o["type"] == "diff_finding" and o["value"] == "SSTI"]


def test_ssti_probe_confirms_template_injection():
    server, base = _make_server(evaluate=True)
    try:
        result = HTTPRunner().run(_step(base), _tool())
        assert _ssti(result)
        assert result["poc_evidence"]["computed_product"]
        assert result["poc_evidence"]["payload"]
        ev = EvidenceStore()
        ev.add(step=_step(base), result=result, observations=result["observations"])
        findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
        assert findings["SSTI"]["status"] == "confirmed" and findings["SSTI"]["severity"] == "high"
    finally:
        server.shutdown()
        server.server_close()


def test_ssti_probe_ignores_plain_reflection():
    # Reflects the payload verbatim without evaluating it -> no SSTI (no false positive).
    server, base = _make_server(evaluate=False)
    try:
        result = HTTPRunner().run(_step(base), _tool())
        assert _ssti(result) == []
        assert result["poc_evidence"] == {}
    finally:
        server.shutdown()
        server.server_close()
