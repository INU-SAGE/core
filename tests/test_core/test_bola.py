"""IDOR/BOLA via two self-provisioned identities: attacker reads victim's object."""

from __future__ import annotations

import json

from sage.core.bola import find_bola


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
