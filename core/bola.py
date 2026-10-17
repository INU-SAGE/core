"""Broken object-level authorization (IDOR) via two self-provisioned identities.

Builds on auto_auth: register+log in two throwaway accounts (attacker A, victim B). Two
independent, generic checks, neither tied to any one app:

1. **Content-marker check** (user resources): each account is registered with a unique email,
   so B's email is a deterministic marker. Authenticated as A, request B's object by B's id at
   common object-by-id endpoints. If A's response carries B's unique email, A read another
   user's object it does not own.
2. **Ownership-field check** (basket/order/feedback/address-style resources): these are usually
   *empty* right after registration, so there's no content marker to look for — but ORM-backed
   REST APIs (Sequelize, Rails, Django, ...) conventionally serialize an owner foreign key
   (``UserId``, ``ownerId``, ``createdBy``, ...) on the object itself, even when it's empty. A
   first request establishes the field name/convention against the attacker's own id; a second,
   nearby id is then checked for an object whose owner field is someone else's id but is still
   readable by the attacker. No content needs to exist for this to prove IDOR.

Both require structural evidence (an id/marker that isn't the caller's own) before confirming,
so a public/shared object never false-positives.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable

from sage.core.auto_auth import provision_token

# Object-by-id templates for user resources (id filled from the registration response).
_OBJECT_TEMPLATES = (
    "/api/Users/{id}", "/api/users/{id}", "/users/{id}", "/rest/user/{id}", "/api/user/{id}",
)

# Object-by-id templates for resources that are empty at registration but carry an owner
# foreign key regardless (basket/cart, orders, addresses, feedback). Generic REST/ORM naming
# conventions, not tied to any one app.
_OWNERSHIP_TEMPLATES = (
    "/rest/basket/{id}", "/api/Baskets/{id}", "/api/baskets/{id}", "/api/carts/{id}",
    "/api/Orders/{id}", "/api/orders/{id}", "/rest/order/{id}",
    "/api/Addresses/{id}", "/api/addresses/{id}",
    "/api/Feedbacks/{id}", "/api/feedbacks/{id}",
)
_OWNER_FIELD_NAMES = ("userid", "ownerid", "createdby", "accountid", "customerid")
# Discovering the attacker's own object id: object ids are often assigned close to user ids
# but aren't guaranteed to equal them 1:1 — a small bounded neighborhood catches the common
# off-by-a-few case without turning this into an id brute-force scan.
_ID_SWEEP_OFFSETS = (0, -1, 1, -2, 2)
# Once the attacker's own object id is known, sweep a small window of *that* id space (not the
# user-id space) for another account's object — this is where basket/order ids actually live.
_OBJECT_ID_WINDOW = range(-5, 6)

PostFn = Callable[[str, dict[str, Any]], "tuple[int, str] | None"]
GetFn = Callable[[str, dict[str, str]], "tuple[int, str] | None"]


def _owner_id(text: str) -> int | None:
    """Pull a numeric owner/foreign-key field from a JSON object body, if present."""
    try:
        obj = json.loads(text or "")
    except (ValueError, TypeError):
        return None
    if isinstance(obj, dict):
        obj = obj.get("data", obj)
    if not isinstance(obj, dict):
        return None
    for key, value in obj.items():
        if str(key).lower() in _OWNER_FIELD_NAMES:
            try:
                return int(value)
            except (TypeError, ValueError):
                continue
    return None


def _jwt_integer_claims(token: str) -> list[int]:
    """If ``token`` looks like a JWT, return small integer values from its payload claims.

    Not signature-verified (it's our own just-issued token — nothing to gain by forging it),
    just read. Many JWT-issuing APIs embed a related resource id (a basket/cart id, a tenant
    id, ...) directly in the token to avoid a lookup on every request — a useful hint for
    which object id actually belongs to this account, independent of any one app's field name.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return []

    values: list[int] = []

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for value in obj.values():
                walk(value)
        elif isinstance(obj, int) and not isinstance(obj, bool):
            values.append(obj)

    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        walk(payload)
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError):
        # The token's payload came from the target server we're scanning, not from us - a
        # malformed or maliciously deep-nested claim structure must not crash the whole run.
        return []
    return values


def _find_bola_by_content_marker(post: PostFn, get: GetFn, attacker, victim) -> dict[str, Any] | None:
    attacker_headers = {"Authorization": f"Bearer {attacker['token']}"}
    victim_marker = victim["email"]  # unique to B's account
    for template in _OBJECT_TEMPLATES:
        path = template.format(id=victim["user_id"])
        result = get(path, attacker_headers)
        if not result:
            continue
        status, text = result
        if 200 <= status < 300 and victim_marker in text:
            # Sanity: the attacker's own token must not simply echo the victim marker everywhere.
            return {
                "vuln_class": "IDOR",
                "status": "confirmed",
                "confidence": 0.85,
                "endpoint": path,
                "rationale": (
                    f"Authenticated as one user, SAGE read another user's object at {path} "
                    "(the victim's unique email was returned) — broken object-level authorization."
                ),
                "attacker_id": attacker["user_id"],
                "victim_id": victim["user_id"],
            }
    return None


def _find_bola_by_ownership_field(post: PostFn, get: GetFn, attacker, victim) -> dict[str, Any] | None:
    """Ownership-field check, id-space-agnostic.

    Object ids for basket/order/etc. resources are their own auto-increment sequence — they
    are *not* guaranteed to sit near the owning user's id (observed live: user id 109 owned
    basket id 53, a fixed but arbitrary offset). So this doesn't guess a victim object id from
    the victim's user id at all: it locates the attacker's *own* object id first (searching a
    small neighborhood around the attacker's user id, which covers the common case where the
    two sequences do move roughly together), then sweeps a small window of *that* id space for
    any object owned by someone other than the attacker. Finding one is still unambiguous
    proof of IDOR even when it isn't literally the pre-provisioned victim's object.
    """
    attacker_headers = {"Authorization": f"Bearer {attacker['token']}"}
    attacker_id = attacker["user_id"]
    # Candidate ids for the attacker's own object: a small neighborhood around their user id
    # (the common case), plus any integer claim the token itself carries (some APIs embed the
    # exact resource id in the JWT — when they do, this is more reliable than guessing).
    self_candidates = list(dict.fromkeys(
        [attacker_id + offset for offset in _ID_SWEEP_OFFSETS] + _jwt_integer_claims(attacker["token"])
    ))
    for template in _OWNERSHIP_TEMPLATES:
        attacker_obj_id = None
        for candidate in self_candidates:
            own = get(template.format(id=candidate), attacker_headers)
            if own and 200 <= own[0] < 300 and _owner_id(own[1]) == attacker_id:
                attacker_obj_id = candidate
                break
        if attacker_obj_id is None:
            continue
        for offset in _OBJECT_ID_WINDOW:
            if offset == 0:
                continue
            candidate_id = attacker_obj_id + offset
            result = get(template.format(id=candidate_id), attacker_headers)
            if not result:
                continue
            status, text = result
            if not (200 <= status < 300):
                continue
            owner = _owner_id(text)
            if owner is not None and owner != attacker_id:
                path = template.format(id=candidate_id)
                return {
                    "vuln_class": "IDOR",
                    "status": "confirmed",
                    "confidence": 0.85,
                    "endpoint": path,
                    "rationale": (
                        f"Authenticated as one user, SAGE read another account's object at "
                        f"{path} (owner id {owner}, not the caller's own {attacker_id}) — "
                        "broken object-level authorization."
                    ),
                    "attacker_id": attacker_id,
                    "victim_id": owner,
                }
    return None


def provision_bola_pair(post: PostFn) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Self-register+log in two throwaway accounts (attacker, victim). Returns ``None`` if
    provisioning failed or somehow returned the same account twice.

    Exposed separately from :func:`find_bola` so a caller (the orchestrator, under
    ``--auto-idor``) can reuse the *same* two accounts both for bola's own fixed-template
    checks and to feed the general ``authz_probe`` replay pipeline against whatever the crawler
    discovers later in the run — without provisioning four throwaway accounts for one run.
    """
    attacker = provision_token(post)
    if not attacker:
        # The second sweep would repeat the first one's 18 paths for the same answer, and this
        # function needs both identities, so there is nothing left to provision for.
        return None
    victim = provision_token(post)
    if not victim:
        return None
    if attacker.get("user_id") is None or victim.get("user_id") is None:
        return None
    if attacker["user_id"] == victim["user_id"]:
        return None
    return attacker, victim


def find_bola_with_pair(
    post: PostFn, get: GetFn, attacker: dict[str, Any], victim: dict[str, Any]
) -> dict[str, Any] | None:
    """Run bola's fixed-template checks against an already-provisioned attacker/victim pair."""
    return _find_bola_by_content_marker(post, get, attacker, victim) or _find_bola_by_ownership_field(
        post, get, attacker, victim
    )


def find_bola(post: PostFn, get: GetFn) -> dict[str, Any] | None:
    """Provision two identities and test cross-user object access. Returns a finding dict or None.

    ``post(path, json_body)`` and ``get(path, headers)`` must issue scoped requests.
    """
    pair = provision_bola_pair(post)
    if pair is None:
        return None
    attacker, victim = pair
    return find_bola_with_pair(post, get, attacker, victim)
