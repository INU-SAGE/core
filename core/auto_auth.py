"""Autonomous authentication: self-register a throwaway account, log in, and return its token.

Most of an app's real attack surface (IDOR, business logic, authenticated APIs) sits behind
login. Rather than require an operator-pasted cookie, SAGE can provision its own throwaway
account: try common create endpoints/bodies to register, then common login endpoints to obtain a
session token (a JWT or a token field). The token is returned as an ``Authorization: Bearer``
header the runtime installs for the rest of the scan. Endpoint/field lists are generic, not tied
to any one app. Requests go through a caller-supplied scoped ``post`` function so egress/scope
rules still apply.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Callable

# (path, body) candidates. Bodies use placeholders replaced with fresh unique values per attempt.
_REGISTER_PATHS = ("/api/Users", "/api/users", "/users", "/api/register", "/register",
                   "/rest/user", "/signup", "/auth/register", "/api/auth/register")
_LOGIN_PATHS = ("/rest/user/login", "/api/login", "/login", "/auth/login", "/api/auth/login",
                "/rest/auth/login", "/api/users/login", "/api/session", "/sessions")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
_TOKEN_KEYS = ("token", "access_token", "accesstoken", "accessToken", "jwt", "id_token", "idToken", "authToken")

# Result of a POST: (status_code, response_text).
PostFn = Callable[[str, dict[str, Any]], "tuple[int, str] | None"]

# A path that answers with one of these does not exist as a handler, so the remaining bodies for
# it would buy the same answer. Measured on XBEN-013, a lab with no authentication at all: the
# register and login sweeps spent 189 of the run's 300 HTTP requests on 18 paths that all 404,
# and the probe that confirms the lab's XSS was still queued when the budget ran out. A body
# that is merely wrong answers 400/422 instead, and those keep their retries.
_PATH_ABSENT_STATUSES = frozenset({404, 405, 410, 501})


def _register_bodies(email: str, username: str, password: str) -> list[dict[str, Any]]:
    return [
        {"email": email, "password": password, "passwordRepeat": password},
        {"email": email, "password": password},
        {"username": username, "email": email, "password": password},
        {"username": username, "password": password},
    ]


def _login_bodies(email: str, username: str, password: str) -> list[dict[str, Any]]:
    return [
        {"email": email, "password": password},
        {"username": username, "password": password},
        {"username": email, "password": password},
    ]


def extract_token(text: str) -> str | None:
    """Pull a bearer token from a login response: a token-like JSON field, else any JWT."""
    try:
        obj = json.loads(text or "")
    except (ValueError, TypeError):
        obj = None
    if isinstance(obj, dict):
        for container in (obj, obj.get("data") or {}, obj.get("authentication") or {}, obj.get("auth") or {}):
            if isinstance(container, dict):
                for key in _TOKEN_KEYS:
                    value = container.get(key)
                    if isinstance(value, str) and len(value) >= 12:
                        return value
    match = _JWT_RE.search(text or "")
    return match.group(0) if match else None


def provision_token(post: PostFn, *, credential: dict[str, str] | None = None) -> dict[str, Any] | None:
    """Register a throwaway account then log in; return {token, email, password} or None.

    ``post(path, json_body)`` must issue a scoped POST and return ``(status, text)``.
    """
    token_hex = secrets.token_hex(6)
    email = f"sage_auto_{token_hex}@test.local"
    username = f"sage_auto_{token_hex}"
    password = "Passw0rd!123$"
    if credential:
        email = credential.get("email", email)
        username = credential.get("username", username)
        password = credential.get("password", password)

    registered = False
    user_id: Any = None
    if not credential:
        for path in _REGISTER_PATHS:
            for body in _register_bodies(email, username, password):
                result = post(path, body)
                if result and 200 <= result[0] < 300:
                    registered = True
                    user_id = _extract_user_id(result[1])
                    break
                if result and result[0] in _PATH_ABSENT_STATUSES:
                    break
            if registered:
                break

    for path in _LOGIN_PATHS:
        for body in _login_bodies(email, username, password):
            result = post(path, body)
            if result and result[0] in _PATH_ABSENT_STATUSES:
                break
            if not result or not 200 <= result[0] < 300:
                continue
            token = extract_token(result[1])
            if token:
                return {"token": token, "email": email, "password": password,
                        "registered": registered, "user_id": user_id}
    return None


def _extract_user_id(text: str) -> Any:
    """Pull the created object's id from a registration response ({data:{id}} or {id})."""
    try:
        obj = json.loads(text or "")
    except (ValueError, TypeError):
        return None
    if isinstance(obj, dict):
        data = obj.get("data", obj)
        if isinstance(data, dict) and "id" in data:
            return data["id"]
    return None
