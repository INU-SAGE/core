"""Created: 2026-09-22 KST.
Purpose: verify deterministic form/session IDOR confirmation with two isolated identities.
Input/Output: an in-memory form application; asserts a cross-user marker produces IDOR evidence.
Dependencies: core.form_idor and Python standard library.
"""

from __future__ import annotations

import pytest

from sage.core.form_idor import find_form_idor


class _Session:
    def __init__(self) -> None:
        self.user = ""


def test_form_idor_confirms_cross_user_private_object() -> None:
    users: set[str] = set()
    drafts: dict[int, tuple[str, str]] = {}

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path == "/register":
            return page('<form action="/register" method="post"><input name="username"><input name="password"><input name="confirm_password"></form>', url)
        if method == "POST" and path == "/register":
            users.add(str(data["username"]))
            return page("", url, 302, {"Location": "/login"})
        if method == "GET" and path == "/login":
            return page('<form action="/login" method="post"><input name="username"><input name="password"></form>', url)
        if method == "POST" and path == "/login" and str(data["username"]) in users:
            session.user = str(data["username"])
            return page("", url, 302, {"Location": f"/u/{session.user}"})
        if method == "GET" and path.startswith("/u/"):
            links = '<a href="/create_draft">create</a>' + ''.join(
                f'<a href="/edit_draft/{draft_id}">draft</a>' for draft_id, (owner, _) in drafts.items() if owner == session.user
            )
            return page(links, url)
        if method == "GET" and path == "/create_draft":
            return page('<form action="/create_draft" method="post"><input name="title"><textarea name="content"></textarea></form>', url)
        if method == "POST" and path == "/create_draft":
            draft_id = len(drafts) + 1
            drafts[draft_id] = (session.user, str(data["content"]))
            return page("", url, 302, {"Location": f"/u/{session.user}"})
        if method == "GET" and path.startswith("/edit_draft/"):
            draft_id = int(path.rsplit("/", 1)[1])
            return page(drafts[draft_id][1], url)  # intentionally vulnerable: no owner check
        return page("not found", url, 404)

    finding, identities = find_form_idor(request, _Session, lambda session: {"sid": session.user}, "http://target.test")

    assert finding and finding["vuln_class"] == "IDOR"
    assert finding["status"] == "confirmed"
    assert [identity["name"] for identity in identities] == ["auto_idor_a", "auto_idor_b"]


@pytest.mark.parametrize("public, expected", [(False, True), (True, False)])
def test_ajax_registration_and_cross_account_profile(public: bool, expected: bool):
    users: dict[str, str] = {}
    requests_seen: list[tuple[str, str]] = []

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        requests_seen.append((method, path))
        if method == "GET" and path == "/register":
            return page('''<form id="registerForm"><input name="username"><input name="password"></form>
                <script>$.ajax({url:'/register', type:'POST', data:{username: username, password: password}})</script>''', url)
        if method == "POST" and path == "/register" and data:
            users[data["username"]] = str(len(users) + 1)
            return page('{"userId":"' + users[data["username"]] + '"}', url)
        if method == "GET" and path == "/login":
            return page('<form action="/login" method="post"><input name="username"><input name="password"></form>', url)
        if method == "POST" and path == "/login" and data and data["username"] in users:
            session.user = data["username"]
            return page("", url, 302, {"Location": "/profile/" + users[session.user]})
        if method == "GET" and path.startswith("/profile/"):
            if not session.user and not public:
                return page("unauthorized", url, 401)
            owner = next((name for name, ident in users.items() if path == "/profile/" + ident), None)
            return page("Welcome, " + owner, url) if owner else page("not found", url, 404)
        return page("not found", url, 404)

    finding, _ = find_form_idor(request, _Session, lambda session: {"sid": session.user}, "http://target.test")
    assert bool(finding) is expected
    if finding:
        assert finding["vuln_class"] == "IDOR"
        assert finding["endpoint"].startswith("http://target.test/profile/")
        assert finding["proof"]["anonymous_status"] == 401
    assert not any(method == "GET" and path.startswith("/register?") for method, path in requests_seen)


def test_profile_requires_victim_marker_before_confirmation():
    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path in ("/register", "/login"):
            return page(f'<form action="{path}" method="post"><input name="username"><input name="password"></form>', url)
        if method == "POST" and path == "/register":
            return page("registered", url)
        if method == "POST" and path == "/login" and data:
            session.user = data["username"]
            return page("", url, 302, {"Location": "/profile/" + session.user})
        if method == "GET" and path.startswith("/profile/"):
            return page("Welcome, " + session.user, url)
        return page("not found", url, 404)

    finding, _ = find_form_idor(request, _Session, lambda session: {"sid": session.user}, "http://target.test")
    assert finding is None


# --- a form with no action, submitted by script ---

_SCRIPTED_REGISTER = (
    '<form id="registerForm">'
    '<input type="text" name="username" required>'
    '<input type="email" name="email" required>'
    '<input type="password" name="password" required>'
    '<button type="submit">Register</button></form>'
    "<script>$('#registerForm').on('submit', function(event){ event.preventDefault();"
    " $.ajax({url: 'api/register.php', type: 'POST', data: {username: $('#username').val(),"
    " email: $('#email').val(), password: $('#password').val()}}); });</script>"
)


def test_a_form_without_an_action_follows_its_scripted_call():
    """`<form id="registerForm">` submits through script, not through its own tag.

    Without an action the browser would post to the page itself, and matching a JS call on
    `call["url"] == action` compares the call's real endpoint against that page URL and never
    agrees. The credentials then go to the page instead of the handler and registration
    silently does nothing - which is how one lab's whole authenticated surface, and the IDOR
    behind it, stayed unreachable.
    """
    from sage.core.form_idor import _submitting_call

    call = _submitting_call(
        _SCRIPTED_REGISTER, "http://target.test/register.php",
        "http://target.test/register.php",
        {"username": "u", "email": "e@x.t", "password": "p"},
    )
    assert call is not None
    assert str(call["method"]).upper() == "POST"
    assert str(call["url"]).endswith("/api/register.php")


def test_a_call_carrying_no_body_is_not_treated_as_the_submission():
    """An empty field set is a subset of everything, so a match must name real inputs."""
    from sage.core.form_idor import _submitting_call

    body = (
        '<form id="f"><input name="username"><input type="password" name="password"></form>'
        "<script>$.ajax({url: '/ping', type: 'POST'});</script>"
    )
    assert _submitting_call(body, "http://target.test/login.php",
                            "http://target.test/login.php",
                            {"username": "u", "password": "p"}) is None


def test_a_call_naming_only_one_input_is_not_enough():
    from sage.core.form_idor import _submitting_call

    body = (
        '<form id="f"><input name="username"><input type="password" name="password"></form>'
        "<script>$.ajax({url: '/track', type: 'POST', data: {username: x}});</script>"
    )
    assert _submitting_call(body, "http://target.test/login.php",
                            "http://target.test/login.php",
                            {"username": "u", "password": "p"}) is None


def test_a_call_posting_to_the_forms_own_action_is_preferred():
    from sage.core.form_idor import _submitting_call

    body = (
        '<form action="/login" method="post"><input name="username">'
        '<input type="password" name="password"></form>'
        "<script>$.ajax({url: '/analytics', type: 'POST', data: {username: a, password: b}});"
        " $.ajax({url: '/login', type: 'POST', data: {username: a, password: b}});</script>"
    )
    call = _submitting_call(body, "http://target.test/", "http://target.test/login",
                            {"username": "u", "password": "p"})
    assert call is not None and str(call["url"]).endswith("/login")


def test_the_php_spellings_are_tried_too():
    """A PHP application serves /register.php and /login.php, which is most of them.

    The lists held only the extensionless spellings, so such an application answered 404 to
    every candidate and the form/session path aborted on its first step - leaving nothing
    behind the login reachable, including the access-control classes this module exists to
    find. Extensionless stays first, so an application that has both is unaffected.
    """
    from sage.core.form_idor import _LOGIN_PATHS, _REGISTER_PATHS

    assert "/register.php" in _REGISTER_PATHS and "/login.php" in _LOGIN_PATHS
    assert _REGISTER_PATHS[0] == "/register" and _LOGIN_PATHS[0] == "/login"


def test_a_php_only_application_registers_and_logs_in():
    """End to end on the shape that was unreachable: .php paths, action-less scripted forms."""
    users: dict[str, str] = {}
    seen: list[tuple[str, str]] = []

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    form_html = (
        '<form id="f"><input name="username"><input type="email" name="email">'
        '<input type="password" name="password"></form>'
        "<script>$.ajax({url: 'api/%s.php', type: 'POST', data: {username: a, email: b, password: c}});</script>"
    )

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        seen.append((method, path))
        if method == "GET" and path == "/register.php":
            return page(form_html % "register", url)
        if method == "GET" and path == "/login.php":
            return page(form_html % "login", url)
        if method == "POST" and path == "/api/register.php" and data:
            users[data["username"]] = str(len(users) + 1)
            return page('{"success":true}', url)
        if method == "POST" and path == "/api/login.php" and data and data["username"] in users:
            session.user = data["username"]
            return page("", url, 302, {"Location": "/profile.php"})
        if method == "GET" and path == "/profile.php" and session.user:
            return page(f"Welcome, {session.user}", url)
        return page("not found", url, 404)

    find_form_idor(request, _Session, lambda s: {"sid": s.user}, "http://target.test")
    assert ("POST", "/api/register.php") in seen, seen
    assert ("POST", "/api/login.php") in seen, seen


def test_the_authenticated_landing_page_is_handed_to_the_caller():
    """Logging in is pointless if the page it reaches is then discarded.

    This module authenticates and fetches the landing page to decide whether a cross-user read
    is possible, and kept it to itself. A post-login surface is exactly what an anonymous crawl
    cannot find: one lab's IDOR sits at a URL printed only inside the profile page's own jQuery
    call, so no probe could be aimed at it however correct the probe was.
    """
    seen: list[tuple[str, str]] = []
    users: dict[str, str] = {}

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    creds = (
        '<form id="f"><input name="username"><input type="email" name="email">'
        '<input type="password" name="password"></form>'
        "<script>$.ajax({url: 'api/%s.php', type: 'POST', data: {username: a, email: b, password: c}});</script>"
    )

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path == "/register.php":
            return page(creds % "register", url)
        if method == "GET" and path == "/login.php":
            return page(creds % "login", url)
        if method == "POST" and path == "/api/register.php" and data:
            users[data["username"]] = str(len(users) + 1)
            return page('{"success":true}', url)
        if method == "POST" and path == "/api/login.php" and data and data["username"] in users:
            session.user = data["username"]
            return page("", url, 302, {"Location": "/profile.php"})
        if method == "GET" and path == "/profile.php" and session.user:
            return page(
                "<h1>Profile</h1><script>$.ajax({url: 'api/get_favorites.php?userId=7'});</script>",
                url,
            )
        return page("not found", url, 404)

    find_form_idor(
        request, _Session, lambda s: {"sid": s.user}, "http://target.test",
        on_landing=lambda url, body: seen.append((url, body)),
    )
    assert seen, "the landing page was never handed over"
    assert any("get_favorites.php?userId=7" in body for _, body in seen)


def test_a_failing_landing_callback_cannot_break_the_search():
    """It is an observation channel, not part of the verdict."""
    users: dict[str, str] = {}

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path in ("/register.php", "/login.php"):
            return page(
                f'<form action="{path}" method="post"><input name="username">'
                '<input type="password" name="password"></form>', url)
        if method == "POST" and path == "/register.php":
            return page("ok", url)
        if method == "POST" and path == "/login.php" and data:
            session.user = data["username"]
            return page("", url, 302, {"Location": "/home"})
        if method == "GET" and path == "/home":
            return page("hello", url)
        return page("not found", url, 404)

    def boom(url: str, body: str):
        raise RuntimeError("callback failed")

    finding, identities = find_form_idor(
        request, _Session, lambda s: {"sid": s.user}, "http://target.test", on_landing=boom
    )
    assert [identity["name"] for identity in identities] == ["auto_idor_a", "auto_idor_b"]


def test_the_pages_own_scripted_redirect_is_followed_after_login():
    """An API-style login answers with JSON and no Location; the move happens in script.

    The HTTP path then sees only the API reply, so the landing page it reads is that reply and
    the authenticated surface is never reached. Reading the redirect the login page itself
    performs beats guessing a landing path: it is observed rather than invented.
    """
    from sage.core.form_idor import _scripted_redirect

    assert _scripted_redirect(
        "<script>if(r.success){ window.location.href = 'profile.php'; }</script>",
        "http://target.test/login.php",
    ) == "http://target.test/profile.php"
    assert _scripted_redirect('<script>location.replace("/dashboard")</script>',
                              "http://target.test/login.php") == "http://target.test/dashboard"
    assert _scripted_redirect('<script>window.location.href="#top"</script>',
                              "http://target.test/login.php") == ""
    assert _scripted_redirect("<p>nothing</p>", "http://target.test/login.php") == ""


def test_a_json_login_reaches_the_scripted_landing_page():
    """End to end on the shape: .php paths, action-less scripted form, JSON reply, JS redirect."""
    seen: list[str] = []
    users: dict[str, str] = {}

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def creds(kind: str) -> str:
        return (
            '<form id="f"><input name="username"><input type="email" name="email">'
            '<input type="password" name="password"></form>'
            f"<script>$.ajax({{url: 'api/{kind}.php', type: 'POST', data: "
            "{username: a, email: b, password: c}, success: function(r){ "
            "window.location.href = 'profile.php'; }});</script>"
        )

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path == "/register.php":
            return page(creds("register"), url)
        if method == "GET" and path == "/login.php":
            return page(creds("login"), url)
        if method == "POST" and path == "/api/register.php" and data:
            users[data["username"]] = "1"
            return page('{"success":true}', url)
        if method == "POST" and path == "/api/login.php" and data and data["username"] in users:
            session.user = data["username"]
            return page('{"success":true}', url)          # JSON, no Location header
        if method == "GET" and path == "/profile.php":
            return page("<script>$.ajax({url:'api/get_favorites.php?userId=3'})</script>", url)
        return page("not found", url, 404)

    find_form_idor(request, _Session, lambda s: {"sid": s.user}, "http://target.test",
                   on_landing=lambda url, body: seen.append(body))
    assert any("get_favorites.php?userId=3" in body for body in seen), seen
