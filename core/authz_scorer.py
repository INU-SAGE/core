"""Deterministic access-control scorer for multi-identity request replays.

Given the responses to the *same* request under several identities (authenticated accounts
plus anonymous), decide — with no LLM — whether access control is broken. Two false-positive-
safe signals:

- **BrokenAccessControl (missing authorization)**: an authenticated user gets a substantive
  200, and the *anonymous* replay returns near-identical content. The endpoint serves
  protected content to anyone.
- **IDOR / BOLA (object-level)**: the resource *is* access-controlled (anonymous is denied
  401/403), yet two *different* authenticated users receive near-identical content for the
  same object-id request — i.e. one user can read another's object.

Both gate on hard evidence (anonymous status) so a merely public page never trips them.
Findings use the shared ``diff_finding`` shape and fold into confirmation like any other.
"""

from __future__ import annotations

from typing import Any

from sage.core.diff_scorer import ResponseSnapshot, body_similarity
from sage.core.identity import ANONYMOUS

CONFIRMED = "confirmed"
_SIMILARITY_THRESHOLD = 0.9


def _finding(vuln_class, status, confidence, rationale, signals):
    return {
        "vuln_class": vuln_class,
        "status": status,
        "confidence": confidence,
        "rationale": rationale,
        "signals": signals,
        "source": "authz",
    }


def _substantive(snapshot: ResponseSnapshot | None) -> bool:
    return snapshot is not None and snapshot.status == 200 and snapshot.length > 0


def score_access(
    responses: dict[str, ResponseSnapshot],
    *,
    has_id_param: bool,
) -> list[dict[str, Any]]:
    """Score same-request replays keyed by identity name (``anonymous`` is reserved)."""
    findings: list[dict[str, Any]] = []
    anon = responses.get(ANONYMOUS)
    authed = {name: snap for name, snap in responses.items() if name != ANONYMOUS and _substantive(snap)}

    # Missing authorization: an authenticated 200 is also served to anonymous unchanged.
    if authed and _substantive(anon):
        for name, snap in authed.items():
            if body_similarity(snap.body, anon.body) >= _SIMILARITY_THRESHOLD:
                findings.append(_finding(
                    "BrokenAccessControl", CONFIRMED, 0.85,
                    f"Content served to authenticated user '{name}' is returned identically to an "
                    "anonymous request; the endpoint does not enforce authorization.",
                    [f"anon_matches:{name}", "anon_status:200"],
                ))
                break

    # IDOR / BOLA: resource is protected (anon denied) but two users read the same object.
    if has_id_param and anon is not None and anon.status in (401, 403) and len(authed) >= 2:
        names = list(authed.keys())
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                a, b = authed[names[i]], authed[names[j]]
                if body_similarity(a.body, b.body) >= _SIMILARITY_THRESHOLD:
                    findings.append(_finding(
                        "IDOR", CONFIRMED, 0.85,
                        f"An access-controlled object (anonymous denied {anon.status}) returns identical "
                        f"content to distinct users '{names[i]}' and '{names[j]}', proving object-level "
                        "authorization is missing.",
                        [f"cross_user_match:{names[i]}~{names[j]}", f"anon_status:{anon.status}"],
                    ))
                    return findings
    return findings
