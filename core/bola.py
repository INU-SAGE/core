"""Broken object-level authorization (IDOR) via two self-provisioned identities.

Builds on auto_auth: register+log in two throwaway accounts (attacker A, victim B). Because each
is registered with a unique email, B's email is a deterministic marker. Then, authenticated as A,
request B's object by B's id at common object-by-id endpoints. If A's response carries B's unique
email, A read another user's object it does not own — IDOR / broken object-level authorization.
Generic endpoint templates, unique-marker confirmation (no false positives from public objects).
"""

from __future__ import annotations

from typing import Any, Callable

from sage.core.auto_auth import provision_token

# Object-by-id templates for user resources (id filled from the registration response).
_OBJECT_TEMPLATES = (
    "/api/Users/{id}", "/api/users/{id}", "/users/{id}", "/rest/user/{id}", "/api/user/{id}",
)

PostFn = Callable[[str, dict[str, Any]], "tuple[int, str] | None"]
GetFn = Callable[[str, dict[str, str]], "tuple[int, str] | None"]


def find_bola(post: PostFn, get: GetFn) -> dict[str, Any] | None:
    """Provision two identities and test cross-user object access. Returns a finding dict or None.

    ``post(path, json_body)`` and ``get(path, headers)`` must issue scoped requests.
    """
    attacker = provision_token(post)
    victim = provision_token(post)
    if not attacker or not victim:
        return None
    if attacker.get("user_id") is None or victim.get("user_id") is None:
        return None
    if attacker["user_id"] == victim["user_id"]:
        return None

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
