"""Autonomous auth: self-register then log in to obtain a bearer token."""

from __future__ import annotations

import json

from sage.core.auto_auth import extract_token, provision_token

_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123"


def test_extract_token_from_nested_field_and_raw_jwt():
    assert extract_token(json.dumps({"authentication": {"token": _JWT}})) == _JWT
    assert extract_token(json.dumps({"data": {"accessToken": _JWT}})) == _JWT
    assert extract_token(f"...garbage {_JWT} more...") == _JWT
    assert extract_token(json.dumps({"nope": "short"})) is None


def test_provision_registers_then_logs_in():
    calls = {"register": 0, "login": 0}

    def post(path, body):
        if path == "/api/Users":  # only this create path "works"
            calls["register"] += 1
            return (201, json.dumps({"status": "success", "data": {"id": 1, "email": body.get("email")}}))
        if path == "/rest/user/login":
            calls["login"] += 1
            # login succeeds only after a registration and with email+password
            if "email" in body and "password" in body:
                return (200, json.dumps({"authentication": {"token": _JWT}}))
        return (404, "not found")

    result = provision_token(post)
    assert result and result["token"] == _JWT
    assert result["registered"] is True
    assert calls["register"] >= 1 and calls["login"] >= 1
    assert result["email"].startswith("sage_auto_")


def test_provision_returns_none_when_no_login_works():
    def post(path, body):
        if path in ("/api/Users",):
            return (201, json.dumps({"data": {"id": 1}}))
        return (404, "nope")  # no login endpoint works -> no token

    assert provision_token(post) is None
