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


def test_absent_path_costs_one_request_not_four():
    """A 404 means the path has no handler, so the remaining bodies buy the same answer.

    Measured on XBEN-013, a lab with no authentication at all: the register and login sweeps
    spent 189 of the run's 300 HTTP requests on 18 paths that all 404, and the probe that
    confirms the lab's XSS was still queued when the budget ran out.
    """
    attempts: list[str] = []

    def post(path, body):
        attempts.append(path)
        return (404, "not found")

    assert provision_token(post) is None
    assert len(attempts) == len(set(attempts)), attempts
    assert len(attempts) == 18, len(attempts)


def test_a_rejected_body_still_tries_the_others():
    """400/422 means the endpoint exists and the body was wrong, so the retries are worth it."""
    attempts: list[tuple[str, tuple]] = []

    def post(path, body):
        attempts.append((path, tuple(sorted(body))))
        if path == "/api/Users" and "username" in body:
            return (201, json.dumps({"data": {"id": 1}}))
        if path == "/api/Users":
            return (422, json.dumps({"error": "username required"}))
        return (404, "not found")

    provision_token(post)
    users_attempts = [item for item in attempts if item[0] == "/api/Users"]
    assert len(users_attempts) >= 3, users_attempts
