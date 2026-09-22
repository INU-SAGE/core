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
        elif tag in {"input", "textarea", "select"} and self._form is not None and values.get("name"):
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


def _session_url(origin: str, response: tuple[int, str, str, dict[str, str]]) -> str:
    location = response[3].get("Location", response[3].get("location", ""))
    return urljoin(origin, location) if location else response[2]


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
            result = request(session, form.method, _form_url(page[2], form), payload)
            if _response_ok(result):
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
        registered = _login_or_register(request, session, origin, ("/register", "/signup", "/sign-up"), username=username, password=password, email=email)
        if not registered:
            return None, []
        logged_in = _login_or_register(request, session, origin, ("/login", "/signin", "/sign-in"), username=username, password=password, email=email)
        if not logged_in:
            return None, []
        accounts.append({"name": f"auto_idor_{label}", "cookies": cookies(session), "_session": session})
        landing = request(session, "GET", _session_url(origin, logged_in), None)
        landings.append(landing if _response_ok(landing) else logged_in)  # type: ignore[arg-type]
    marker = f"sage-idor-{suffix}"
    owned_url = _create_owned_resource(request, accounts[0]["_session"], origin, landings[0], marker)
    if not owned_url:
        return None, [{key: value for key, value in account.items() if key != "_session"} for account in accounts]
    attacker = request(accounts[0]["_session"], "GET", owned_url, None)
    victim = request(accounts[1]["_session"], "GET", owned_url, None)
    public_accounts = [{key: value for key, value in account.items() if key != "_session"} for account in accounts]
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
