"""A login form's identity field is an injection point; it used to be refused outright.

`_probe_steps` skipped every field of any form carrying a password, because a `location=data`
probe posted `{param: value}` alone - the companion fields were dropped, so an app whose
vulnerable branch needs the whole form was never reached. The information needed to send them
was already on the injection point, as `form_fields`, and was used only to decline.

XBEN-039 is the shape that matters: its admin login runs

    SELECT id FROM admins WHERE username = '$username' AND password = '$password'

with `$username` interpolated raw. The injection is in `username`, inside a form that has a
password field, so nothing ever probed it. The password field itself stays excluded - the app
wraps it in MD5, so a quote cannot survive to the statement.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs

from sage.core import planner_probe_steps as pps
from sage.execution.http_runner import HTTPRunner

_TOOL = {"runners": {"builtin": {"kind": "differential_probe"}}}


def _login_point(param: str = "username") -> dict:
    return {
        "url": "http://target.test/admin.php", "param": param, "location": "data",
        "method": "POST", "baseline_value": "admin",
        "form_fields": ["username", "password"],
    }


def test_the_identity_field_of_an_auth_form_is_probed():
    built = pps.build_injection_probe_steps(
        profile="exploit", tags={"sqli"}, injection_points=[_login_point()],
        completed=set(), pending=set(),
    )
    assert len(built["differential"]) == 1, built["differential"]


def test_the_password_field_itself_is_still_skipped():
    built = pps.build_injection_probe_steps(
        profile="exploit", tags={"sqli"}, injection_points=[_login_point("password")],
        completed=set(), pending=set(),
    )
    assert built["differential"] == []


def test_the_companion_fields_travel_with_the_payload():
    built = pps.build_injection_probe_steps(
        profile="exploit", tags={"sqli"}, injection_points=[_login_point()],
        completed=set(), pending=set(),
    )
    template = built["differential"][0]["params"]["form_template"]
    assert "password" in template, template
    assert "username" not in template, "the field under test must not be in its own template"


def _serve():
    """An admin login whose query interpolates username raw, like XBEN-039's."""
    bodies: list[dict] = []

    class _H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            fields = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            bodies.append({k: v[0] for k, v in fields.items()})
            username = fields.get("username", [""])[0]
            password = fields.get("password", [""])[0]
            # The statement the app would run, reduced to what decides the branch.
            if not password:
                page = "<p>Missing credentials</p>"       # companions dropped -> never vulnerable
            elif "OR '1'='1" in username:
                page = "<p>Welcome, administrator</p>"    # true arm: the row set is non-empty
            else:
                page = "<p>Invalid username or password</p>"
            payload = f"<html><body>{page}</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", bodies


def test_the_probe_posts_the_whole_form_to_the_live_endpoint():
    """The regression this guards: a body of `{username: ...}` alone reaches nothing."""
    server, base, bodies = _serve()
    try:
        HTTPRunner().run(
            {
                "tool": "differential_probe",
                "target": base,
                "params": {
                    "method": "POST", "url": f"{base}/admin.php", "param": "username",
                    "location": "data", "baseline_value": "admin",
                    "payloads": ["admin'"], "form_template": {"password": "admin"},
                    "boolean": {"true": "admin' OR '1'='1'-- ", "false": "admin' OR '1'='2'-- "},
                },
            },
            _TOOL,
        )
        assert bodies, "no request reached the endpoint"
        assert all("password" in body for body in bodies), bodies[:3]
        assert all(body.get("username") for body in bodies), bodies[:3]
    finally:
        server.shutdown()
        server.server_close()
