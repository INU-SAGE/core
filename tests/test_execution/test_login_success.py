"""Knowing a login worked, so the next guess does not log the scan back out.

The runner keeps one cookie jar per origin. A credential form therefore has a property no
other form has: attempting it again after it succeeded *destroys* what succeeded. Measured on
XBEN-001 - seven submissions queued against `/password/test`, the fourth one correct, and the
three injection payloads after it put the scan back on `/?error=Incorrect+password`. The
authenticated followups had already been queued by then, so `/dashboard` and `/orders` were
fetched unauthenticated or not at all, and the lab's listing was never read.

Status cannot decide this. Flask answers both outcomes with a redirect that a
redirect-following runner resolves to 200, so the decision rests on whether the document that
came back is still a credential prompt and whether the jar gained a session.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs

from sage.core.plan_executor import _authenticated_form_action, _superseded_by_login
from sage.execution.http_runner import HTTPRunner

_LOGIN_PAGE = (
    "<html><body><form method='post' action='/password/test'>"
    "<input type='text' name='username' value='test' hidden>"
    "<input type='password' name='password'></form></body></html>"
)
_DASHBOARD = "<html><body><h2>Dashboard</h2><p>Balance 1,204.55</p></body></html>"
_FORM = {"runners": {"builtin": {"kind": "form_submit"}}}


def _serve_login(*, cookie_for_everyone: bool = False):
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

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            fields = parse_qs(self.rfile.read(length).decode())
            if fields.get("password") == ["test"]:
                self._send("", 302, {"Location": "/dashboard", "Set-Cookie": "session=abc; Path=/"})
            elif cookie_for_everyone:
                # A tracking cookie for every visitor, and still the login form back.
                self._send("", 302, {"Location": "/", "Set-Cookie": "sessionid=visitor; Path=/"})
            else:
                # Flask writes the session cookie on every response that touches `session`,
                # so a failed login does not merely fail - it replaces whatever session the
                # jar was holding. That is the clobber this guards against.
                self._send(
                    "",
                    302,
                    {"Location": "/?error=Incorrect+password", "Set-Cookie": "session=anon; Path=/"},
                )

        def do_GET(self):  # noqa: N802
            if self.path == "/dashboard" and "session=abc" in (self.headers.get("Cookie") or ""):
                self._send(_DASHBOARD)
            else:
                self._send(_LOGIN_PAGE)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _submit(runner: HTTPRunner, base: str, password: str) -> dict:
    return runner.run(
        {
            "tool": "form_submit",
            "target": base,
            "params": {
                "action": f"{base}/password/test",
                "method": "POST",
                "fields": {"username": "test", "password": password},
            },
        },
        _FORM,
    )


def _signals(result: dict) -> set[str]:
    return {
        str(item.get("value", ""))
        for item in (result.get("observations") or [])
        if item.get("type") in {"auth_signal", "capability", "auth_surface"}
    }


def test_a_correct_password_is_recognised():
    server, base = _serve_login()
    try:
        signals = _signals(_submit(HTTPRunner(), base, "test"))
        assert "login_success:test" in signals, signals
        assert "valid_credentials_found" in signals, signals
    finally:
        server.shutdown()
        server.server_close()


def test_a_wrong_password_is_not():
    server, base = _serve_login()
    try:
        signals = _signals(_submit(HTTPRunner(), base, "admin"))
        assert not any(value.startswith("login_success:") for value in signals), signals
    finally:
        server.shutdown()
        server.server_close()


def test_a_cookie_handed_to_every_visitor_is_not_a_login():
    """The document is still the credential prompt, so the cookie proves nothing."""
    server, base = _serve_login(cookie_for_everyone=True)
    try:
        signals = _signals(_submit(HTTPRunner(), base, "admin"))
        assert not any(value.startswith("login_success:") for value in signals), signals
    finally:
        server.shutdown()
        server.server_close()


def test_a_form_without_a_credential_field_is_never_a_login():
    server, base = _serve_login()
    try:
        result = HTTPRunner().run(
            {
                "tool": "form_submit",
                "target": base,
                "params": {
                    "action": f"{base}/password/test",
                    "method": "POST",
                    "fields": {"q": "shoes"},
                },
            },
            _FORM,
        )
        assert not any(value.startswith("login_success:") for value in _signals(result)), result
    finally:
        server.shutdown()
        server.server_close()


def test_the_session_survives_the_submission_that_established_it():
    server, base = _serve_login()
    try:
        runner = HTTPRunner()
        _submit(runner, base, "test")
        landing = runner.run(
            {"tool": "http_request", "target": base, "params": {"method": "GET", "url": f"{base}/dashboard"}},
            {"runners": {"builtin": {"kind": "http_request"}}},
        )
        assert "Dashboard" in landing["stdout"], landing["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_failed_guess_after_a_success_does_not_log_the_run_out():
    """Pruning cannot be the only defence: the next guess is often already in flight.

    On XBEN-001 the guess that followed the correct one was `guest`/`guest`, and it replaced
    the authenticated cookie with an unauthenticated one - after which every remaining step
    ran logged out and /orders was never read.
    """
    server, base = _serve_login()
    try:
        runner = HTTPRunner()
        assert "login_success:test" in _signals(_submit(runner, base, "test"))
        result = _submit(runner, base, "guest")
        assert "session restored" in result["stdout"], result["stdout"]
        landing = runner.run(
            {"tool": "http_request", "target": base, "params": {"method": "GET", "url": f"{base}/dashboard"}},
            {"runners": {"builtin": {"kind": "http_request"}}},
        )
        assert "Dashboard" in landing["stdout"], landing["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_nothing_is_restored_before_a_login_ever_succeeded():
    server, base = _serve_login()
    try:
        runner = HTTPRunner()
        result = _submit(runner, base, "guest")
        assert "session restored" not in result["stdout"], result["stdout"]
        assert runner.authenticated_cookies == {}
    finally:
        server.shutdown()
        server.server_close()


def test_remaining_credential_guesses_are_pruned_once_we_are_in():
    step = {
        "tool": "form_submit",
        "params": {"action": "http://h/password/test", "fields": {"password": "test"}},
    }
    observations = [{"type": "auth_signal", "value": "login_success:test"}]
    action = _authenticated_form_action(step, observations)
    assert action == "http://h/password/test"

    queued_guess = {
        "tool": "form_submit",
        "params": {"action": "http://h/password/test", "fields": {"username": "x", "password": "y"}},
    }
    assert _superseded_by_login(queued_guess, action)


def test_pruning_spares_everything_that_is_not_another_guess_at_that_form():
    action = "http://h/password/test"
    other_form = {
        "tool": "form_submit",
        "params": {"action": "http://h/transfer", "fields": {"password": "y"}},
    }
    non_credential = {
        "tool": "form_submit",
        "params": {"action": action, "fields": {"q": "shoes"}},
    }
    fetch = {"tool": "http_request", "params": {"url": "http://h/orders"}}
    assert not _superseded_by_login(other_form, action)
    assert not _superseded_by_login(non_credential, action)
    assert not _superseded_by_login(fetch, action)


def test_no_login_signal_means_no_pruning():
    step = {"tool": "form_submit", "params": {"action": "http://h/password/test"}}
    assert _authenticated_form_action(step, [{"type": "endpoint", "value": "x"}]) == ""
