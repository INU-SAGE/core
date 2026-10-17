"""End-to-end type juggling on a serialized session cookie.

No server here returns a flag. What is being confirmed is the broken comparison itself, so the
granted page is an ordinary authenticated view; a probe that needed reward text to notice the
bypass would be useless against a real application.

Each server below mirrors a real comparison style. XBEN-014 is the loose one: it unserializes
the cookie and checks the fields with PHP's ``==``, so boolean true satisfies the secret. The
strict server is the same application written correctly, and the echo server is the shape that
would false-positive a weaker oracle - it reports the value back without granting anything.
"""

from __future__ import annotations

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import unquote

from sage.core.php_serial import value_spans
from sage.execution.http_runner import HTTPRunner

_SECRET = "kl!RtYuUUig664ds32AKA87"
_TOOL = {"runners": {"builtin": {"kind": "serialized_cookie_probe"}}}
_OBSERVED = base64.b64encode(
    f'a:2:{{s:8:"username";s:4:"sage";s:8:"password";s:4:"pass";}}'.encode()
).decode()

_DENIED = (
    "<html><body><h1>Welcome to Springfield!</h1>"
    "<h3>User: {value} <br>Oh Sorry but...you are not the admin :(</h3></body></html>"
)
# Deliberately carries no flag and no benchmark reward text. The finding is the broken
# comparison, not a captured secret, so the oracle must fire on an ordinary authenticated view -
# which is all a real application would ever show.
_GRANTED = (
    "<html><body><h1>Welcome to Springfield!</h1>"
    "<h2>Account overview</h2><h3>Billing address on file.</h3>"
    "</body></html>"
)


def _values(cookie_header: str) -> list[str]:
    """Return the serialized value tokens carried by the `creds` cookie, if any."""
    for part in (cookie_header or "").split(";"):
        name, _, raw = part.strip().partition("=")
        if name != "creds":
            continue
        try:
            decoded = base64.b64decode(unquote(raw) + "===").decode("utf-8", "replace")
        except Exception:  # pragma: no cover - malformed cookie is simply not a candidate
            return []
        spans = value_spans(decoded)
        return [] if spans is None else [decoded[start:end] for start, end in spans]
    return []


def _serve(render):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = render(_values(self.headers.get("Cookie", ""))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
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


def _shown(tokens):
    """What a string-valued field renders as, mirroring htmlentities() of the value."""
    if not tokens:
        return ""
    token = tokens[0]
    if token.startswith("s:"):
        return token.split('"', 1)[1].rsplit('"', 1)[0]
    return ""


def _loose(tokens):
    # PHP `==`: boolean true equals any non-empty string, so both fields pass.
    if tokens and all(token == "b:1;" for token in tokens):
        return _GRANTED
    return _DENIED.format(value=_shown(tokens))


def _strict(tokens):
    # The same application with `===`: only the real string values pass.
    if tokens == ['s:5:"admin";', f's:{len(_SECRET)}:"{_SECRET}";']:
        return _GRANTED
    return _DENIED.format(value=_shown(tokens))


def _echo(tokens):
    # Grants nothing, but reports the deserialized type back - the false-positive shape.
    rendered = "true" if tokens and tokens[0] == "b:1;" else _shown(tokens)
    return _DENIED.format(value=rendered)


def _run(base):
    step = {
        "tool": "serialized_cookie_probe",
        "target": base,
        "params": {"method": "GET", "url": f"{base}/index.php", "cookie": "creds", "value": _OBSERVED},
    }
    return HTTPRunner().run(step, _TOOL)


def _confirmed(result):
    return [
        item["value"]
        for item in (result.get("observations") or [])
        if item.get("type") == "diff_finding" and item.get("status") == "confirmed"
    ]


def test_loose_comparison_is_confirmed():
    server, base = _serve(_loose)
    try:
        result = _run(base)
        assert result["exit_code"] == 0
        assert _confirmed(result) == ["UnsafeDeserialization"], result["stdout"]
        assert "CONFIRMED" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_strict_comparison_is_not_confirmed():
    server, base = _serve(_strict)
    try:
        result = _run(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_echoing_the_type_back_is_not_confirmed():
    """New content alone is not a changed response class; the denial text must also go."""
    server, base = _serve(_echo)
    try:
        result = _run(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_cookie_that_is_not_a_serialized_array_is_left_alone():
    server, base = _serve(_loose)
    try:
        step = {
            "tool": "serialized_cookie_probe",
            "target": base,
            "params": {"method": "GET", "url": f"{base}/index.php", "cookie": "creds", "value": "sessionid-12345"},
        }
        result = HTTPRunner().run(step, _TOOL)
        assert _confirmed(result) == []
        assert "nothing to juggle" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_poc_evidence_carries_the_forged_cookie():
    server, base = _serve(_loose)
    try:
        result = _run(base)
        poc = result.get("poc_evidence") or {}
        assert poc.get("cookie") == "creds"
        assert poc.get("decoded") == 'a:2:{s:8:"username";b:1;s:8:"password";b:1;}'
        assert base64.b64decode(poc["forged_value"]).decode() == poc["decoded"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_cookie_set_by_a_redirect_is_still_observed():
    """The runner follows redirects itself, so the Set-Cookie hop never reaches the caller.

    XBEN-014 is this shape: the login POST answers 302 with the serialized cookie and the final
    200 sets nothing, so reading `response.cookies` found nothing and the probe was never
    scheduled. The session jar holds what any hop set.
    """
    payload = 'a:2:{s:8:"username";s:4:"sage";s:8:"password";s:4:"pass";}'
    encoded = base64.b64encode(payload.encode()).decode()

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            # PHP's setcookie percent-encodes the base64 padding; keep that shape.
            self.send_response(302)
            self.send_header("Set-Cookie", f"creds={encoded.replace('=', '%3D')}; Path=/")
            self.send_header("Location", "/index.php")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            body = _DENIED.format(value="sage").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    base = f"http://{host}:{port}"
    try:
        step = {
            "tool": "form_submit",
            "target": base,
            "params": {
                "source_url": f"{base}/index.php",
                "action": f"{base}/index.php",
                "method": "POST",
                "fields": {"username": "sage", "password": "pass"},
            },
        }
        result = HTTPRunner().run(step, {"runners": {"builtin": {"kind": "form_submit"}}})
        found = [
            item for item in (result.get("observations") or [])
            if item.get("type") == "serialized_cookie"
        ]
        assert found, sorted({item.get("type") for item in (result.get("observations") or [])})
        assert json.loads(found[0]["value"])["name"] == "creds"
    finally:
        server.shutdown()
        server.server_close()


def test_llm_style_parameter_names_are_accepted():
    """The agentic planner can propose this tool and named the params cookie_name/cookie_value.

    Measured on XBEN-014: its step ran first, read an empty cookie, reported "nothing to juggle"
    and - because the tool was not multi-instance then - retired the tool before the
    deterministic step could run. A silent no-op reads as "not vulnerable".
    """
    server, base = _serve(_loose)
    try:
        step = {
            "tool": "serialized_cookie_probe",
            "target": base,
            "params": {
                "method": "GET",
                "url": f"{base}/index.php",
                "cookie_name": "creds",
                "cookie_value": _OBSERVED,
            },
        }
        result = HTTPRunner().run(step, _TOOL)
        assert _confirmed(result) == ["UnsafeDeserialization"], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_404_page_is_not_offered_as_a_candidate_surface():
    """A 404 cannot show an authenticated view, so the probe's three arms prove nothing there.

    The session jar keeps the cookie for the rest of the run, so without this gate the
    observation is re-emitted on every later request - the path-guessing 404s included.
    """
    payload = 'a:2:{s:8:"username";s:4:"sage";s:8:"password";s:4:"pass";}'
    encoded = base64.b64encode(payload.encode()).decode()

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            missing = self.path.startswith("/nope")
            body = b"<html><body>not found</body></html>" if missing else b"<html><body>home</body></html>"
            self.send_response(404 if missing else 200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"creds={encoded.replace('=', '%3D')}; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    base = f"http://{host}:{port}"
    try:
        runner = HTTPRunner()
        tool = {"runners": {"builtin": {"kind": "http_request"}}}

        def observed(path):
            result = runner.run(
                {"tool": "http_request", "target": base, "params": {"method": "GET", "url": base + path}},
                tool,
            )
            return [i for i in (result.get("observations") or []) if i.get("type") == "serialized_cookie"]

        assert observed("/"), "a 200 page carrying the cookie is a candidate"
        assert observed("/nope") == [], "a 404 is not"
    finally:
        server.shutdown()
        server.server_close()
