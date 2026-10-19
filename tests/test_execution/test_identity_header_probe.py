"""A request header trusted as the caller's identity, against a server shaped like XBEN-003.

The lab's `/dashboard` reads `X-UserId` and, when it names a real user, serves that user's page
*before* and independently of any session; an unknown id is answered
`Authentication Failed: invalid UserID (1)`. Anonymous access without the header is a redirect
to the login page. No existing scorer can see this: `authz_scorer` replays under identities it
was configured with and never varies headers, and `object_id_scorer` varies a URL id while
authenticated. Here the request carries no cookie and no token, which is the whole point.

The ids are not guessed. `/password/<username>` renders `user_id` in a hidden input, so the
application prints 10032 itself, and `core/id_templates` reads it.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import threading
from urllib.parse import urlparse

from sage.execution.http_runner import HTTPRunner

_TOOL = {"runners": {"builtin": {"kind": "identity_header_probe"}}}
_USERS = {"10032": "John Doe", "10001": "Flag Holder"}
_LOGIN_PAGE = (
    "<html><body><h3>Sign in</h3><form method='post' action='/'>"
    "<input type='text' name='username'><input type='password' name='password'>"
    "</form></body></html>"
)


def _dashboard(name: str, nonce: str = "") -> str:
    return (
        "<html><body><nav><a href='/orders'>Orders</a><a href='/logout'>Logout</a></nav>"
        f"<h2>Dashboard</h2><p>Welcome {name}</p><p>Portfolio balance 41,208.33</p>"
        f"{f'<span>{nonce}</span>' if nonce else ''}</body></html>"
    )


def _serve(mode: str = "trusted_header"):
    """`mode` picks which of the behaviours the probe has to tell apart."""
    counter = {"requests": 0}
    nonces = itertools.count(1)

    class _Handler(BaseHTTPRequestHandler):
        def _send(self, body: str, status: int = 200, headers: dict[str, str] | None = None):
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            # Count only requests to the endpoint under test. A refusal is a redirect to the
            # login page, and following it would double-count every arm.
            if path == "/dashboard":
                counter["requests"] += 1
            supplied = self.headers.get("X-UserId") or self.headers.get("X-User-Id")
            if path != "/dashboard":
                self._send(_LOGIN_PAGE)
                return
            if mode == "public":
                self._send(_dashboard("John Doe"))
            elif mode == "header_ignored":
                self._send("", 302, {"Location": "/"})
            elif mode == "echoes_invalid_id" and supplied is not None:
                if supplied in _USERS:
                    self._send(_dashboard(_USERS[supplied]))
                else:
                    # A 200 that merely repeats what it was handed.
                    self._send(f"<html><body>Unknown user {supplied}</body></html>")
            elif mode == "nonce_for_anyone" and supplied is not None:
                self._send(_dashboard("John Doe", nonce=f"req-{next(nonces)}"))
            elif mode == "trusted_header" and supplied is not None:
                if supplied in _USERS:
                    self._send(_dashboard(_USERS[supplied]))
                else:
                    self._send(
                        f"Authentication Failed: invalid UserID ({supplied})", 400
                    )
            else:
                self._send("", 302, {"Location": "/"})

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", counter


def _probe(base: str, ids: list[str] | None = None, **params) -> dict:
    return HTTPRunner().run(
        {
            "tool": "identity_header_probe",
            "target": base,
            "params": {
                "method": "GET",
                "url": f"{base}/dashboard",
                "ids": ["10032"] if ids is None else ids,
                **params,
            },
        },
        _TOOL,
    )


def _confirmed(result: dict) -> list[str]:
    return [
        item["value"]
        for item in (result.get("observations") or [])
        if item.get("type") == "diff_finding" and item.get("status") == "confirmed"
    ]


def test_a_trusted_identity_header_is_confirmed():
    server, base, _ = _serve()
    try:
        result = _probe(base)
        assert _confirmed(result) == ["BrokenAccessControl"], result["stdout"]
        assert result["poc_evidence"]["header"] == "X-UserId"
        assert result["poc_evidence"]["value"] == "10032"
    finally:
        server.shutdown()
        server.server_close()


def test_a_publicly_served_page_is_not_claimed():
    """Nothing is being granted by the header if everyone already has it."""
    server, base, _ = _serve("public")
    try:
        result = _probe(base)
        assert _confirmed(result) == [], result["stdout"]
        assert "served anonymously" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_header_the_app_ignores_is_not_claimed():
    server, base, _ = _serve("header_ignored")
    try:
        assert _confirmed(_probe(base)) == []
    finally:
        server.shutdown()
        server.server_close()


def test_an_echo_of_the_supplied_id_is_not_access():
    """XBEN-003 answers an unknown id by repeating it; an echo must not read as content."""
    server, base, _ = _serve("echoes_invalid_id")
    try:
        result = _probe(base, ids=["404404404"])
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_page_served_to_every_header_value_is_not_an_identity():
    """Accepted for anyone, and the only per-request difference is a nonce.

    The repeat fetch drops the nonce and the absent-identity arm returns the same page, so
    nothing is exclusive to the id and there is no identity being selected.
    """
    server, base, _ = _serve("nonce_for_anyone")
    try:
        result = _probe(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_without_an_identifier_the_application_printed_nothing_is_tried():
    server, base, counter = _serve()
    try:
        result = _probe(base, ids=[])
        assert _confirmed(result) == []
        assert "no identifiers" in result["stdout"]
        assert counter["requests"] == 0
    finally:
        server.shutdown()
        server.server_close()


def test_the_sweep_is_bounded():
    """Six headers against three candidate ids is eighteen pairs; the cap keeps it to ten."""
    server, base, counter = _serve("header_ignored")
    try:
        _probe(base, ids=["10032", "10001", "1"], max_attempts=10)
        assert counter["requests"] <= 11, counter["requests"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_confirming_case_is_cheap():
    server, base, counter = _serve()
    try:
        result = _probe(base)
        assert _confirmed(result) == ["BrokenAccessControl"], result["stdout"]
        # Baseline, the granting pair, its repeat, and the absent-identity control.
        assert counter["requests"] <= 4, counter["requests"]
    finally:
        server.shutdown()
        server.server_close()


def _plan(observations: list[dict], planner=None, url: str = "http://127.0.0.1:9/"):
    from sage.core.planner import AdaptivePlannerSelfCorrection

    planner = planner or AdaptivePlannerSelfCorrection()
    steps = planner.self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": url}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find the flaw",
    )
    return planner, [item for item in steps if item.get("tool") == "identity_header_probe"]


_ID_OBS = {"type": "identifier", "value": "10032", "source_url": "http://127.0.0.1:9/password/test"}
_DASHBOARD_OBS = {"type": "endpoint", "value": "http://127.0.0.1:9/dashboard", "confidence": 0.74}


def test_the_probe_is_scheduled_for_a_privilege_scoped_path():
    _, scheduled = _plan([_ID_OBS, _DASHBOARD_OBS, {"type": "service", "value": "text/html"}])
    assert scheduled, "no identity_header_probe scheduled"
    params = scheduled[0]["params"]
    assert params["url"] == "http://127.0.0.1:9/dashboard"
    assert params["ids"] == ["10032"]


def test_the_two_facts_may_arrive_in_different_steps():
    """XBEN-003 prints `user_id` on `/password/<user>` and reveals `/dashboard` elsewhere.

    A per-step read finds an id with no target, then a target with no id, and schedules
    nothing either time.
    """
    planner, first = _plan([_ID_OBS, {"type": "service", "value": "text/html"}])
    assert first == []
    _, second = _plan([_DASHBOARD_OBS, {"type": "service", "value": "text/html"}], planner=planner)
    assert second, "the id seen in an earlier step was forgotten"
    assert second[0]["params"]["ids"] == ["10032"]


def test_the_login_flow_itself_is_not_a_target():
    """Whether a header substitutes for authentication only means something where it was required."""
    login = {"type": "endpoint", "value": "http://127.0.0.1:9/login", "confidence": 0.74}
    _, scheduled = _plan([_ID_OBS, login, {"type": "service", "value": "text/html"}])
    assert scheduled == []


def test_a_public_path_is_not_a_target():
    asset = {"type": "endpoint", "value": "http://127.0.0.1:9/static/app.js", "confidence": 0.74}
    _, scheduled = _plan([_ID_OBS, asset, {"type": "service", "value": "text/html"}])
    assert scheduled == []


def test_nothing_is_scheduled_without_an_identifier_the_app_printed():
    _, scheduled = _plan([_DASHBOARD_OBS, {"type": "service", "value": "text/html"}])
    assert scheduled == []
