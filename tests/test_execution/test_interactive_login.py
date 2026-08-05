from __future__ import annotations

import json
import threading
import pytest

from sage.execution.browser_runner import BrowserRunner
from sage.execution.interactive_login import InteractiveLoginCapture, captured_session_from_state
from sage.execution.http_runner import HTTPRunner
from sage.execution.runner import ExecutionRuntime


def _storage_state() -> dict:
    return {
        "cookies": [
            {
                "name": "session",
                "value": "cookie-secret-value",
                "domain": "example.test",
                "path": "/",
                "httpOnly": True,
                "secure": True,
                "expires": -1,
            },
            {
                "name": "idp",
                "value": "do-not-forward",
                "domain": "identity.test",
                "path": "/",
            },
        ],
        "origins": [
            {
                "origin": "https://example.test",
                "localStorage": [{"name": "access_token", "value": "jwt-secret-value"}],
            }
        ],
    }


def test_captured_session_filters_target_cookies_and_never_exposes_values_in_metadata_or_repr():
    captured = captured_session_from_state(
        target="https://example.test/account",
        identity_name="attacker",
        storage_state=_storage_state(),
        session_storage={"https://example.test": {"csrf": "csrf-secret"}},
        token_key="access_token",
    )

    assert [cookie["name"] for cookie in captured.http_cookies] == ["session"]
    assert captured.http_headers == {"Authorization": "Bearer jwt-secret-value"}
    assert captured.identity_config()["cookies"] == {"session": "cookie-secret-value"}
    safe = json.dumps(captured.safe_metadata())
    assert "cookie-secret-value" not in safe
    assert "jwt-secret-value" not in safe
    assert "csrf-secret" not in safe
    assert "cookie-secret-value" not in repr(captured)


def test_visible_login_launches_headful_chromium_and_captures_memory_state():
    seen: dict = {}

    class _Page:
        url = "http://127.0.0.1:8080/account"

        def goto(self, url, **kwargs):
            seen["goto"] = url

        def wait_for_timeout(self, milliseconds):
            threading.Event().wait(milliseconds / 1000)

        def evaluate(self, script):
            seen["session_storage_script"] = script
            return {"session_token": "session-storage-secret"}

    class _Context:
        def route(self, pattern, handler):
            seen["route"] = pattern

        def new_page(self):
            return _Page()

        def storage_state(self):
            seen["storage_state_without_path"] = True
            return {
                "cookies": [{"name": "sid", "value": "secret", "domain": "127.0.0.1", "path": "/"}],
                "origins": [],
            }

        def close(self):
            seen["context_closed"] = True

    class _Browser:
        def new_context(self, **kwargs):
            seen["context_options"] = kwargs
            return _Context()

        def close(self):
            seen["browser_closed"] = True

    class _Chromium:
        def launch(self, **kwargs):
            seen["launch"] = kwargs
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    capture = InteractiveLoginCapture(input_fn=lambda prompt: seen.setdefault("prompt", prompt) and "")
    capture._sync_playwright = lambda: (lambda: _Playwright())

    result = capture.capture(
        target="http://127.0.0.1:8080/account",
        identity_name="primary",
        timeout_sec=30,
        token_key="session_token",
    )

    assert seen["launch"] == {"headless": False}
    assert seen["context_options"] == {"ignore_https_errors": False}
    assert seen["goto"] == "http://127.0.0.1:8080/account"
    assert seen["route"] == "**/*"
    assert seen["storage_state_without_path"] is True
    assert "sessionStorage.key(index)" in seen["session_storage_script"]
    assert "Array.from(sessionStorage)" not in seen["session_storage_script"]
    assert seen["context_closed"] is True and seen["browser_closed"] is True
    assert result.http_headers == {"Authorization": "Bearer session-storage-secret"}


def test_visible_login_pumps_playwright_events_while_waiting_for_terminal_confirmation():
    event_pumped = threading.Event()
    seen: dict = {}

    class _Page:
        url = "http://127.0.0.1:8080/account"

        def goto(self, url, **kwargs):
            return None

        def wait_for_timeout(self, milliseconds):
            seen["wait_ms"] = milliseconds
            event_pumped.set()

        def evaluate(self, script):
            return {}

    class _Context:
        def route(self, pattern, handler):
            return None

        def new_page(self):
            return _Page()

        def storage_state(self):
            return {"cookies": [], "origins": []}

        def close(self):
            return None

    class _Browser:
        def new_context(self, **kwargs):
            return _Context()

        def close(self):
            return None

    class _Chromium:
        def launch(self, **kwargs):
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def wait_for_confirmation(prompt):
        seen["prompt"] = prompt
        assert event_pumped.wait(1), "Playwright events were not pumped while waiting for input"
        return ""

    capture = InteractiveLoginCapture(input_fn=wait_for_confirmation)
    capture._sync_playwright = lambda: (lambda: _Playwright())

    capture.capture(target="http://127.0.0.1:8080/account")

    assert seen["wait_ms"] == 50
    assert "press Enter" in seen["prompt"]


def test_runtime_installs_and_clears_interactive_session_without_cache():
    runtime = ExecutionRuntime()
    state = _storage_state()
    runtime.configure_browser_session(
        target="https://example.test/account",
        storage_state=state,
        session_storage={"https://example.test": {"temporary": "secret"}},
        cookies=state["cookies"],
        headers={"Authorization": "Bearer secret-token"},
        authenticated_origin="https://example.test",
        browser_channel="chrome",
    )

    session = runtime.http._session("https://example.test/account")
    assert runtime.cache_enabled is False
    assert session.cookies.get_dict(domain=".example.test") == {}
    assert session.cookies.get_dict(domain="example.test") == {"session": "cookie-secret-value"}
    assert runtime.http.session_headers["https://example.test"]["Authorization"] == "Bearer secret-token"
    assert runtime.browser.session_storage_state["cookies"]
    assert runtime.browser.session_storage
    assert runtime.browser.browser_channel == "chrome"

    runtime.clear_sensitive_state()

    assert runtime.http.sessions == {}
    assert runtime.http.session_headers == {}
    assert runtime.browser.session_storage_state == {}
    assert runtime.browser.session_storage == {}
    assert runtime.browser.browser_channel == "chromium"


def test_runtime_keeps_named_browser_identities_isolated_and_first_http_session_default():
    runtime = ExecutionRuntime()
    attacker_state = {
        "cookies": [{"name": "sid", "value": "attacker-secret", "domain": "example.test", "path": "/"}],
        "origins": [],
    }
    victim_state = {
        "cookies": [{"name": "sid", "value": "victim-secret", "domain": "example.test", "path": "/"}],
        "origins": [],
    }
    runtime.configure_browser_session(
        target="https://example.test/account",
        storage_state=attacker_state,
        session_storage={"https://example.test": {"role": "attacker"}},
        cookies=attacker_state["cookies"],
        headers={"Authorization": "Bearer attacker-token"},
        authenticated_origin="https://example.test",
        identity_name="attacker",
        make_default=True,
    )
    runtime.configure_browser_session(
        target="https://example.test/account",
        storage_state=victim_state,
        session_storage={"https://example.test": {"role": "victim"}},
        cookies=victim_state["cookies"],
        headers={"Authorization": "Bearer victim-token"},
        authenticated_origin="https://example.test",
        identity_name="victim",
        make_default=False,
    )

    assert runtime.browser.default_identity == "attacker"
    assert runtime.browser.identity_storage_states["attacker"]["cookies"][0]["value"] == "attacker-secret"
    assert runtime.browser.identity_storage_states["victim"]["cookies"][0]["value"] == "victim-secret"
    assert runtime.browser.identity_session_storage["attacker"]["https://example.test"]["role"] == "attacker"
    assert runtime.browser.identity_session_storage["victim"]["https://example.test"]["role"] == "victim"
    assert runtime.http._session("https://example.test/account").cookies.get("sid") == "attacker-secret"
    assert runtime.http.session_headers["https://example.test"]["Authorization"] == "Bearer attacker-token"

    runtime.clear_sensitive_state()

    assert runtime.browser.identity_storage_states == {}
    assert runtime.browser.identity_session_storage == {}
    assert runtime.browser.default_identity == ""


def test_browser_runner_rehydrates_local_and_session_storage_in_new_context():
    seen: dict = {}

    class _Context:
        def add_init_script(self, *, script):
            seen["script"] = script

    class _Browser:
        def new_context(self, **kwargs):
            seen["options"] = kwargs
            return _Context()

    runner = BrowserRunner(
        session_storage_state={"cookies": [], "origins": [{"origin": "https://example.test", "localStorage": []}]},
        session_storage={"https://example.test": {"temporary": "session-secret"}},
    )
    runner._new_context(_Browser())

    assert seen["options"]["storage_state"]["origins"][0]["origin"] == "https://example.test"
    assert "sessionStorage.setItem" in seen["script"]
    assert "session-secret" in seen["script"]


def test_browser_runner_selects_explicit_named_identity_state():
    seen: dict = {}

    class _Context:
        def add_init_script(self, *, script):
            seen["script"] = script

        def add_cookies(self, cookies):
            seen["extra_cookies"] = cookies

    class _Browser:
        def new_context(self, **kwargs):
            seen["options"] = kwargs
            return _Context()

    runner = BrowserRunner(
        session_cookies=[{"name": "legacy", "value": "must-not-leak"}],
        session_storage_state={"cookies": [{"name": "sid", "value": "default"}], "origins": []},
        identity_storage_states={
            "attacker": {"cookies": [{"name": "sid", "value": "attacker"}], "origins": []},
            "victim": {"cookies": [{"name": "sid", "value": "victim"}], "origins": []},
        },
        identity_session_storage={
            "attacker": {"https://example.test": {"role": "attacker"}},
            "victim": {"https://example.test": {"role": "victim"}},
        },
    )
    runner._new_context(_Browser(), "victim")

    assert seen["options"]["storage_state"]["cookies"][0]["value"] == "victim"
    assert "victim" in seen["script"]
    assert "attacker" not in seen["script"]
    assert "extra_cookies" not in seen

    with pytest.raises(ValueError, match="not configured"):
        runner._new_context(_Browser(), "missing")


def test_login_url_on_another_host_requires_explicit_auth_scope():
    capture = InteractiveLoginCapture(input_fn=lambda prompt: "")

    with pytest.raises(ValueError, match="outside target/auth scope"):
        capture.capture(
            target="https://example.test/account",
            login_url="https://identity.test/login",
        )


def test_registered_and_explicit_credentials_are_removed_on_cross_origin_redirect():
    runner = HTTPRunner()
    runner.session_headers["https://example.test"] = {"Authorization": "Bearer runtime-secret"}
    runner._scope_denial = lambda *args, **kwargs: None
    sent: list[tuple[str, dict]] = []

    class _Response:
        def __init__(self, status, url, location=""):
            self.status_code = status
            self.url = url
            self.headers = {"Location": location} if location else {}

    responses = [
        _Response(302, "https://example.test/start", "https://other.test/finish"),
        _Response(200, "https://other.test/finish"),
    ]

    def send(session, *, url, headers, **kwargs):
        sent.append((url, dict(headers)))
        return responses.pop(0)

    runner._send_budgeted_request = send
    response, denial = runner._request_with_scope(
        object(),
        method="GET",
        url="https://example.test/start",
        params={},
        data=None,
        json_body=None,
        headers={"Cookie": "sid=explicit-secret", "X-Test": "safe"},
        timeout=5,
        allow_redirects=True,
        allowlist=["example.test", "other.test"],
    )

    assert denial is None and response.status_code == 200
    assert sent[0][1]["Authorization"] == "Bearer runtime-secret"
    assert sent[0][1]["Cookie"] == "sid=explicit-secret"
    assert sent[1][1] == {"X-Test": "safe"}
