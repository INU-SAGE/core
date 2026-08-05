"""End-to-end access-control probe against a real multi-user app.

Exercises the whole channel: the runner replays the same request under each configured
identity + anonymous and the scorer confirms IDOR (protected object readable by another
user) and BrokenAccessControl (authed content served to anonymous), while a properly
session-scoped endpoint produces no finding.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from sage.core.confirmation import confirm_findings
from sage.core.identity import Identity
from sage.execution.http_runner import HTTPRunner
from sage.memory.evidence_store import EvidenceStore


def _sid(handler: BaseHTTPRequestHandler) -> str:
    cookie = handler.headers.get("Cookie", "") or ""
    for part in cookie.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k == "sid":
                return v
    return ""


class _MultiUserHandler(BaseHTTPRequestHandler):
    USERS = {"alice-token": "alice", "bob-token": "bob"}

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        user = self.USERS.get(_sid(self))

        if path == "/doc":  # IDOR: protected but object is not owner-scoped
            if user is None:
                return self._send(403, b"forbidden")
            doc_id = (parse_qs(parsed.query).get("id") or ["0"])[0]
            return self._send(200, (f"confidential document {doc_id} contents " * 30).encode())

        if path == "/me":  # safe: session-scoped, each user sees only their own
            if user is None:
                return self._send(403, b"forbidden")
            return self._send(200, (f"private profile of {user} " * 30).encode())

        if path == "/open":  # missing auth: same content for everyone incl. anonymous
            return self._send(200, (b"dashboard widgets and metrics " * 30))

        if path == "/assets/app.js":
            return self._send(200, b"console.log('public')", content_type="application/javascript")

        if path == "/profile-fallback":
            return self._send(
                200,
                b"<!doctype html><html><body><app-root></app-root><script src='/assets/app.js'></script></body></html>",
                content_type="text/html",
            )

        self._send(404, b"nope")

    def _send(self, status: int, body: bytes, *, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def multiuser_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MultiUserHandler)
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


def _runner():
    r = HTTPRunner()
    r.identities = [
        Identity(name="alice", cookies={"sid": "alice-token"}),
        Identity(name="bob", cookies={"sid": "bob-token"}),
    ]
    return r


def _tool():
    return {"runners": {"builtin": {"kind": "authz_probe"}}}


def _classes(result):
    return {o["value"] for o in result["observations"] if o["type"] == "diff_finding"}


def test_authz_probe_detects_idor(multiuser_server):
    runner = _runner()
    step = {"tool": "authz_probe", "target": f"{multiuser_server}/doc?id=7", "params": {"url": f"{multiuser_server}/doc?id=7"}}
    result = runner.run(step, _tool())
    assert result["exit_code"] == 0
    assert "IDOR" in _classes(result)
    assert set(result["poc_evidence"]["identities"]) == {"alice", "bob", "anonymous"}
    assert all(
        len(item["body_sha256"]) == 64
        for item in result["poc_evidence"]["identities"].values()
    )

    ev = EvidenceStore()
    ev.add(step=step, result=result, observations=result["observations"])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert findings["IDOR"]["status"] == "confirmed"
    assert findings["IDOR"]["severity"] == "high"


def test_authz_probe_detects_missing_auth(multiuser_server):
    runner = _runner()
    step = {
        "tool": "authz_probe",
        "target": f"{multiuser_server}/open",
        "params": {"url": f"{multiuser_server}/open", "expected_private": True},
    }
    result = runner.run(step, _tool())
    assert "BrokenAccessControl" in _classes(result)


def test_authz_probe_skips_public_static_resource(multiuser_server):
    runner = _runner()
    step = {
        "tool": "authz_probe",
        "target": f"{multiuser_server}/assets/app.js",
        "params": {"url": f"{multiuser_server}/assets/app.js", "expected_private": True},
    }
    result = runner.run(step, _tool())
    assert result["observations"] == []
    assert "public or non-private" in result["stdout"]


def test_authz_probe_skips_spa_history_fallback(multiuser_server):
    runner = _runner()
    step = {
        "tool": "authz_probe",
        "target": f"{multiuser_server}/profile-fallback",
        "params": {"url": f"{multiuser_server}/profile-fallback", "expected_private": True},
    }
    result = runner.run(step, _tool())
    assert result["observations"] == []
    assert "probable SPA document fallback" in result["stdout"]


def test_authz_probe_no_finding_for_session_scoped_endpoint(multiuser_server):
    runner = _runner()
    step = {"tool": "authz_probe", "target": f"{multiuser_server}/me?id=1", "params": {"url": f"{multiuser_server}/me?id=1"}}
    result = runner.run(step, _tool())
    # Each user sees only their own profile and anon is denied -> no IDOR / no missing-auth.
    assert _classes(result) == set()


def test_authz_probe_noop_without_identities(multiuser_server):
    runner = HTTPRunner()  # no identities
    step = {"tool": "authz_probe", "target": f"{multiuser_server}/doc?id=7", "params": {"url": f"{multiuser_server}/doc?id=7"}}
    result = runner.run(step, _tool())
    assert result["exit_code"] == 0
    assert result["observations"] == []


def test_authz_probe_does_not_leak_credentials_in_output(multiuser_server):
    runner = _runner()
    step = {"tool": "authz_probe", "target": f"{multiuser_server}/doc?id=7", "params": {"url": f"{multiuser_server}/doc?id=7"}}
    result = runner.run(step, _tool())
    assert "alice-token" not in result["stdout"]
    assert "bob-token" not in result["stdout"]
