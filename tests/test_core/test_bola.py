"""IDOR/BOLA via two self-provisioned identities: attacker reads victim's object."""

from __future__ import annotations

import base64
import json

from sage.core.bola import _jwt_integer_claims, find_bola, provision_bola_pair


def _fake_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{header}.{body}.sig"


def test_jwt_integer_claims_reads_nested_ints_and_ignores_bools():
    token = _fake_jwt({"data": {"id": 7, "isActive": True}, "bid": 42, "iat": 12345})
    assert set(_jwt_integer_claims(token)) == {7, 42, 12345}


def test_jwt_integer_claims_ignores_non_jwt_tokens():
    assert _jwt_integer_claims("sessiontoken-abcdef-9") == []
    assert _jwt_integer_claims("not.valid") == []


def test_jwt_integer_claims_survives_maliciously_deep_nesting():
    # The payload comes back from the target server we're scanning, not from us - a hostile
    # or broken server returning a deeply nested claim must not crash the whole run with an
    # uncaught RecursionError (this token is provisioned before any real scanning happens).
    depth = 3000
    body = ("{\"a\":" * depth) + "{\"id\": 5}" + ("}" * depth)
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(body.encode()).rstrip(b"=").decode()
    token = f"{header}.{payload}.sig"

    assert _jwt_integer_claims(token) == []


def _make_backend(*, vulnerable: bool):
    """Fake app: registration assigns incrementing ids; GET /api/Users/{id} returns that user's
    object (vulnerable) or only the caller's own / 403 (secure)."""
    state = {"next_id": 1, "by_id": {}, "token_owner": {}}

    def post(path, body):
        if path == "/api/Users":
            uid = state["next_id"]
            state["next_id"] += 1
            state["by_id"][uid] = {"id": uid, "email": body.get("email")}
            return (201, json.dumps({"data": {"id": uid, "email": body.get("email")}}))
        if path == "/rest/user/login":
            # issue a token that encodes the owner id (by email lookup)
            email = body.get("email")
            owner = next((u["id"] for u in state["by_id"].values() if u["email"] == email), None)
            token = f"sessiontoken-abcdef-{owner}"  # realistic length (>= 12 chars)
            state["token_owner"][token] = owner
            return (200, json.dumps({"authentication": {"token": token}}))
        return (404, "nope")

    def get(path, headers):
        token = str(headers.get("Authorization", "")).replace("Bearer ", "")
        caller = state["token_owner"].get(token)
        # parse /api/Users/{id}
        try:
            target_id = int(path.rstrip("/").rsplit("/", 1)[-1])
        except ValueError:
            return (404, "nope")
        obj = state["by_id"].get(target_id)
        if obj is None:
            return (404, "nope")
        if vulnerable or target_id == caller:
            return (200, json.dumps({"data": obj}))
        return (403, "forbidden")  # secure: only own object

    return post, get


def test_bola_confirmed_when_attacker_reads_victim_object():
    post, get = _make_backend(vulnerable=True)
    finding = find_bola(post, get)
    assert finding and finding["vuln_class"] == "IDOR" and finding["status"] == "confirmed"
    assert finding["attacker_id"] != finding["victim_id"]
    assert "/api/Users/" in finding["endpoint"]


def test_no_bola_when_object_access_is_scoped():
    post, get = _make_backend(vulnerable=False)
    assert find_bola(post, get) is None


def _make_basket_backend(*, vulnerable: bool):
    """Fake app where /api/Users/{id} is properly scoped (so the content-marker check finds
    nothing) but /rest/basket/{id} is an empty, ORM-serialized object with a UserId owner field —
    exercising the ownership-field check on its own."""
    state = {"next_id": 1, "by_id": {}, "token_owner": {}}

    def post(path, body):
        if path == "/api/Users":
            uid = state["next_id"]
            state["next_id"] += 1
            state["by_id"][uid] = {"id": uid, "email": body.get("email")}
            return (201, json.dumps({"data": {"id": uid, "email": body.get("email")}}))
        if path == "/rest/user/login":
            email = body.get("email")
            owner = next((u["id"] for u in state["by_id"].values() if u["email"] == email), None)
            token = f"sessiontoken-abcdef-{owner}"
            state["token_owner"][token] = owner
            return (200, json.dumps({"authentication": {"token": token}}))
        return (404, "nope")

    def get(path, headers):
        token = str(headers.get("Authorization", "")).replace("Bearer ", "")
        caller = state["token_owner"].get(token)
        try:
            target_id = int(path.rstrip("/").rsplit("/", 1)[-1])
        except ValueError:
            return (404, "nope")
        if path.startswith("/api/Users/"):
            # scoped: only the caller's own user object is readable
            obj = state["by_id"].get(target_id)
            if obj is None or target_id != caller:
                return (403, "forbidden")
            return (200, json.dumps({"data": obj}))
        if path.startswith("/rest/basket/"):
            # basket id == user id in this fake backend; empty, but carries a UserId owner field
            if target_id not in state["by_id"]:
                return (404, "nope")
            if not vulnerable and target_id != caller:
                return (403, "forbidden")
            return (200, json.dumps({"data": {"id": target_id, "UserId": target_id, "Products": []}}))
        return (404, "nope")

    return post, get


def test_bola_confirmed_via_ownership_field_on_empty_object():
    post, get = _make_basket_backend(vulnerable=True)
    finding = find_bola(post, get)
    assert finding and finding["vuln_class"] == "IDOR" and finding["status"] == "confirmed"
    assert finding["attacker_id"] != finding["victim_id"]
    assert "/rest/basket/" in finding["endpoint"]


def test_no_bola_when_basket_is_scoped_too():
    post, get = _make_basket_backend(vulnerable=False)
    assert find_bola(post, get) is None


def _make_offset_basket_backend(*, vulnerable: bool):
    """Basket ids live in a completely different range from user ids (mirrors a real
    observation against a live target: user id 109 owned basket id 53) and are only
    discoverable via a `bid` claim embedded in the JWT — the ±2 user-id-neighborhood sweep
    alone would never find them."""
    state = {"next_uid": 100, "next_bid": 1, "users": {}, "baskets": {}, "token_owner": {}}

    def post(path, body):
        if path == "/api/Users":
            uid = state["next_uid"]
            state["next_uid"] += 1
            bid = state["next_bid"]
            state["next_bid"] += 1
            state["users"][uid] = {"id": uid, "email": body.get("email")}
            state["baskets"][bid] = uid
            return (201, json.dumps({"data": {"id": uid, "email": body.get("email"), "bid": bid}}))
        if path == "/rest/user/login":
            email = body.get("email")
            match = next((u for u in state["users"].values() if u["email"] == email), None)
            if match is None:
                return (401, "no")
            uid = match["id"]
            bid = next(b for b, owner in state["baskets"].items() if owner == uid)
            token = _fake_jwt({"data": {"id": uid}, "bid": bid})
            state["token_owner"][token] = uid
            return (200, json.dumps({"authentication": {"token": token}}))
        return (404, "nope")

    def get(path, headers):
        token = str(headers.get("Authorization", "")).replace("Bearer ", "")
        caller = state["token_owner"].get(token)
        try:
            target_id = int(path.rstrip("/").rsplit("/", 1)[-1])
        except ValueError:
            return (404, "nope")
        if path.startswith("/api/Users/"):
            if target_id not in state["users"] or target_id != caller:
                return (403, "forbidden")
            return (200, json.dumps({"data": state["users"][target_id]}))
        if path.startswith("/rest/basket/"):
            owner = state["baskets"].get(target_id)
            if owner is None:
                return (404, "nope")
            if not vulnerable and owner != caller:
                return (403, "forbidden")
            return (200, json.dumps({"data": {"id": target_id, "UserId": owner, "Products": []}}))
        return (404, "nope")

    return post, get


def test_bola_confirmed_via_jwt_claim_when_object_id_space_is_offset_from_user_id():
    post, get = _make_offset_basket_backend(vulnerable=True)
    finding = find_bola(post, get)
    assert finding and finding["vuln_class"] == "IDOR" and finding["status"] == "confirmed"
    assert finding["attacker_id"] != finding["victim_id"]
    assert "/rest/basket/" in finding["endpoint"]


def test_no_bola_when_offset_basket_id_space_is_scoped_too():
    post, get = _make_offset_basket_backend(vulnerable=False)
    assert find_bola(post, get) is None


def test_failed_attacker_provisioning_skips_the_second_sweep():
    """Both identities are required, so a failed first sweep makes the second pure waste.

    Three provision_token calls per run (one from the orchestrator, two here) were what turned
    the 18-path sweep into 189 requests on XBEN-013.
    """
    paths: list[str] = []

    def post(path, body):
        paths.append(path)
        return (404, "not found")

    assert provision_bola_pair(post) is None
    assert len(paths) == 18, len(paths)
