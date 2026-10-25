"""Created: 2026-09-22 KST.
Purpose: detect IDOR on authorised form/session applications with two self-created accounts.
Input/Output: a bounded scoped request callback; returns only deterministic cross-user evidence.
Dependencies: Python standard library.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import re
import secrets
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from sage.core.js_calls import extract_js_call_specs


@dataclass
class _Form:
    action: str
    method: str
    fields: dict[str, str]


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[_Form] = []
        self.links: list[str] = []
        self._form: _Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form":
            self._form = _Form(values.get("action", ""), values.get("method", "POST").upper(), {})
        elif tag in {"input", "textarea", "select", "button"} and self._form is not None and values.get("name"):
            self._form.fields[values["name"]] = values.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _parse(html: str) -> _Parser:
    parser = _Parser()
    try:
        parser.feed(html)
    except Exception:
        pass
    return parser


def _credential_fields(form: _Form, *, username: str, password: str, email: str) -> dict[str, str] | None:
    names = {name.lower(): name for name in form.fields}
    password_name = next((names[key] for key in ("password", "pass") if key in names), "")
    if not password_name:
        return None
    payload = dict(form.fields)
    for key in ("username", "user", "login", "name"):
        if key in names:
            payload[names[key]] = username
    for key in ("email", "emailaddress"):
        if key in names:
            payload[names[key]] = email
    payload[password_name] = password
    for key in ("confirm_password", "password_confirm", "passwordrepeat", "repeatpassword"):
        if key in names:
            payload[names[key]] = password
    return payload


def _form_url(base_url: str, form: _Form) -> str:
    return urljoin(base_url, form.action or base_url)


def _response_ok(response: tuple[int, str, str, dict[str, str]] | None) -> bool:
    return bool(response and 200 <= response[0] < 400)


#: `window.location.href = 'profile.php'` and its relatives. An API-style login answers with
#: JSON and no Location header, and the move to the authenticated page happens in script, so
#: the HTTP path sees only the API reply. Reading the redirect the page itself performs beats
#: guessing a landing path: it is observed rather than invented, and it is right for exactly
#: the applications that need it.
_SCRIPTED_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href|\.replace\(|\s*=\s*)\s*=?\s*['"]([^'"<>]{1,200})['"]""",
    re.IGNORECASE,
)


def _scripted_redirect(body: str, page_url: str) -> str:
    """The URL this page's own script navigates to, or an empty string."""
    for match in _SCRIPTED_REDIRECT_RE.finditer(str(body or "")):
        target = match.group(1).strip()
        if not target or target.startswith(("#", "javascript:", "data:")):
            continue
        return urljoin(page_url, target)
    return ""


def _session_url(origin: str, response: tuple[int, str, str, dict[str, str]]) -> str:
    location = response[3].get("Location", response[3].get("location", ""))
    return urljoin(origin, location) if location else response[2]


#: Extensionless first, then the `.php` spellings. The lists held only the extensionless form,
#: so a PHP application serving `/register.php` and `/login.php` - which is most of them -
#: answered 404 to every candidate and the whole form/session path aborted on its first step.
#: Nothing behind the login was reachable after that, including the access-control classes this
#: module exists to find.
#:
#: Each candidate costs one GET and the loop stops at the first page carrying a credential
#: form, so the added cost is three requests per list and only on an application where the
#: extensionless paths do not exist.
_REGISTER_PATHS = ("/register", "/signup", "/sign-up", "/register.php", "/signup.php")
_LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/login.php", "/signin.php")


def _submitting_call(body: str, page_url: str, action: str, payload: dict[str, str]) -> dict | None:
    """The scripted request that submits this form, identified by the fields it carries.

    Preference order: a call that posts to the form's own action, then any call whose body
    names at least two of the form's inputs. The second case is what reaches a form with no
    action attribute, where the browser would submit to the page itself and the script posts
    somewhere else entirely.
    """
    wanted = set(payload)
    candidates = []
    for call in extract_js_call_specs(body, page_url):
        fields = {str(name) for name in (call.get("body_fields") or [])}
        if not fields or not fields <= wanted or len(fields & wanted) < 2:
            continue
        candidates.append(call)
    if not candidates:
        return None
    for call in candidates:
        if str(call.get("url")) == action:
            return call
    return candidates[0]


def _login_or_register(
    request: Callable[[Any, str, str, dict[str, str] | None], tuple[int, str, str, dict[str, str]] | None],
    session: Any,
    origin: str,
    paths: tuple[str, ...],
    *,
    username: str,
    password: str,
    email: str,
) -> tuple[int, str, str, dict[str, str]] | None:
    for path in paths:
        page = request(session, "GET", urljoin(origin, path), None)
        if not _response_ok(page):
            continue
        assert page is not None
        for form in _parse(page[1]).forms:
            payload = _credential_fields(form, username=username, password=password, email=email)
            if payload is None:
                continue
            action = _form_url(page[2], form)
            # A form can carry no action at all - `<form id="registerForm">` - and be submitted
            # by script. Matching a JS call on `call["url"] == action` then compares the call's
            # real endpoint against the page's own URL and never agrees, so the credentials go
            # to the page instead of the handler and registration silently does nothing.
            #
            # The fields are the reliable join: a call whose body carries this form's inputs is
            # this form's submission, wherever it posts. The subset test alone is not enough -
            # an empty `body_fields` is a subset of everything - so a match has to name at
            # least two of the inputs, which a credential form always has.
            call = _submitting_call(page[1], page[2], action, payload)
            method = str(call["method"]).upper() if call else form.method
            target = str(call["url"]) if call else action
            if method == "GET":
                continue  # Credentials must never enter the query string.
            result = request(session, method, target, payload)
            if _response_ok(result):
                assert result is not None
                headers = result[3]
                if not headers.get("Location") and not headers.get("location"):
                    scripted = _scripted_redirect(page[1], page[2])
                    if scripted:
                        headers = {**headers, "Location": scripted}
                        result = (result[0], result[1], result[2], headers)
                return result
    return None


def _create_owned_resource(
    request: Callable[[Any, str, str, dict[str, str] | None], tuple[int, str, str, dict[str, str]] | None],
    session: Any,
    origin: str,
    landing: tuple[int, str, str, dict[str, str]],
    marker: str,
) -> str | None:
    pages = [landing]
    for link in _parse(landing[1]).links[:20]:
        url = urljoin(landing[2], link)
        if urlparse(url).netloc == urlparse(origin).netloc and re.search(r"create|new|draft|post", url, re.I):
            page = request(session, "GET", url, None)
            if _response_ok(page):
                pages.append(page)  # type: ignore[arg-type]
    for page in pages:
        for form in _parse(page[1]).forms:
            names = {name.lower(): name for name in form.fields}
            title = next((names[key] for key in ("title", "name", "subject") if key in names), "")
            content = next((names[key] for key in ("content", "body", "text", "message") if key in names), "")
            if not (title and content):
                continue
            payload = dict(form.fields)
            payload[title] = marker
            payload[content] = marker
            created = request(session, form.method, _form_url(page[2], form), payload)
            if not _response_ok(created):
                continue
            assert created is not None
            follow = request(session, "GET", _session_url(origin, created), None)
            for candidate in (created, follow):
                if not _response_ok(candidate):
                    continue
                assert candidate is not None
                for link in _parse(candidate[1]).links:
                    url = urljoin(candidate[2], link)
                    if marker in link or re.search(r"/\d+(?:$|[/?#])", url):
                        own = request(session, "GET", url, None)
                        if _response_ok(own) and own is not None and marker in own[1]:
                            return url
    return None


def find_form_idor(
    request: Callable[[Any, str, str, dict[str, str] | None], tuple[int, str, str, dict[str, str]] | None],
    new_session: Callable[[], Any],
    cookies: Callable[[Any], dict[str, str]],
    origin: str,
    on_landing: Callable[[str, str], None] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Create A/B accounts and prove whether B can read A's newly-created private object.

    This is deliberately bounded to common registration/login pages and one owned object. It
    runs only behind the explicit ``--auto-idor`` option, since registration and object creation
    change authorised target state.
    """
    suffix = secrets.token_hex(5)
    password = "SageAuto!42"
    accounts: list[dict[str, Any]] = []
    landings: list[tuple[int, str, str, dict[str, str]]] = []
    for label in ("a", "b"):
        username = f"sage_{label}_{suffix}"
        email = f"{username}@test.local"
        session = new_session()
        registered = _login_or_register(request, session, origin, _REGISTER_PATHS, username=username, password=password, email=email)
        if not registered:
            return None, []
        logged_in = _login_or_register(request, session, origin, _LOGIN_PATHS, username=username, password=password, email=email)
        if not logged_in:
            return None, []
        accounts.append({"name": f"auto_idor_{label}", "cookies": cookies(session), "_session": session, "_username": username})
        landing = request(session, "GET", _session_url(origin, logged_in), None)
        landings.append(landing if _response_ok(landing) else logged_in)  # type: ignore[arg-type]
        # Hand the authenticated page to the caller. This module logs in, reads the landing
        # page and then keeps it to itself, so the surface that only exists after login - the
        # scripts and links an anonymous crawl can never see - was discarded. One lab's IDOR
        # lives at a URL printed only in the profile page's own jQuery call, so nothing
        # downstream could ever target it however well the probes worked.
        if on_landing is not None:
            page = landings[-1]
            if _response_ok(page) and page is not None:
                try:
                    on_landing(str(page[2]), str(page[1]))
                except Exception:
                    pass
    marker = f"sage-idor-{suffix}"
    first_url, second_url = landings[0][2], landings[1][2]
    first_path, second_path = urlparse(first_url).path, urlparse(second_url).path
    if (first_url != second_url and
            re.fullmatch(r"/(?:profile|account|users?)/[^/]+", first_path, re.I) and
            re.fullmatch(r"/(?:profile|account|users?)/[^/]+", second_path, re.I) and
            accounts[0]["_username"] in landings[0][1] and
            accounts[1]["_username"] in landings[1][1] and
            accounts[1]["_username"] not in landings[0][1] and
            accounts[0]["_username"] not in landings[1][1]):
        cross = request(accounts[1]["_session"], "GET", first_url, None)
        anonymous = request(new_session(), "GET", first_url, None)
        if (_response_ok(cross) and cross is not None and accounts[0]["_username"] in cross[1]
                and accounts[1]["_username"] not in cross[1]
                and not (_response_ok(anonymous) and anonymous is not None and accounts[0]["_username"] in anonymous[1])):
            return {
                "vuln_class": "IDOR", "status": "confirmed", "confidence": 0.9,
                "endpoint": first_url,
                "rationale": "A second self-created account read the first account's profile by object URL.",
                "proof": {
                    "owner_status": landings[0][0], "cross_user_status": cross[0],
                    "anonymous_status": anonymous[0] if anonymous else None,
                    "owner_marker": accounts[0]["_username"],
                },
            }, [{key: value for key, value in account.items() if not key.startswith("_")} for account in accounts]
    owned_url = _create_owned_resource(request, accounts[0]["_session"], origin, landings[0], marker)
    if not owned_url:
        return None, [{key: value for key, value in account.items() if not key.startswith("_")} for account in accounts]
    attacker = request(accounts[0]["_session"], "GET", owned_url, None)
    victim = request(accounts[1]["_session"], "GET", owned_url, None)
    public_accounts = [{key: value for key, value in account.items() if not key.startswith("_")} for account in accounts]
    if not (_response_ok(attacker) and _response_ok(victim) and attacker is not None and victim is not None):
        return None, public_accounts
    if marker not in attacker[1] or marker not in victim[1]:
        return None, public_accounts
    return {
        "vuln_class": "IDOR",
        "status": "confirmed",
        "confidence": 0.9,
        "endpoint": owned_url,
        "rationale": "A self-created private object was readable by a different self-created account.",
        "proof": {
            "attacker_status": attacker[0],
            "victim_status": victim[0],
            "cross_user_marker": marker,
        },
    }, public_accounts
