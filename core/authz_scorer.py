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
from sage.core.response_evidence import canonical_body, json_diff_summary

CONFIRMED = "confirmed"
_SIMILARITY_THRESHOLD = 0.9


def _finding(vuln_class, status, confidence, rationale, signals, proof=None):
    finding = {
        "vuln_class": vuln_class,
        "status": status,
        "confidence": confidence,
        "rationale": rationale,
        "signals": signals,
        "source": "authz",
    }
    if isinstance(proof, dict):
        finding["proof"] = proof
    return finding


def _substantive(snapshot: ResponseSnapshot | None) -> bool:
    return snapshot is not None and snapshot.status == 200 and snapshot.length > 0


def _canonical_similarity(left: ResponseSnapshot, right: ResponseSnapshot) -> float:
    left_type = left.headers.get("content-type", left.headers.get("Content-Type", ""))
    right_type = right.headers.get("content-type", right.headers.get("Content-Type", ""))
    return body_similarity(
        canonical_body(left.body, left_type).text,
        canonical_body(right.body, right_type).text,
    )


def _pair_proof(left_name: str, left: ResponseSnapshot, right_name: str, right: ResponseSnapshot) -> dict[str, Any]:
    left_canonical = canonical_body(left.body, left.headers.get("Content-Type", ""))
    right_canonical = canonical_body(right.body, right.headers.get("Content-Type", ""))
    return {
        "left_identity": left_name,
        "right_identity": right_name,
        "left_canonical_sha256": left_canonical.sha256,
        "right_canonical_sha256": right_canonical.sha256,
        "structural_diff": json_diff_summary(left.body, right.body),
    }


def score_access(
    responses: dict[str, ResponseSnapshot],
    *,
    has_id_param: bool,
    missing_auth_eligible: bool = True,
) -> list[dict[str, Any]]:
    """Score same-request replays keyed by identity name (``anonymous`` is reserved).

    ``missing_auth_eligible`` gates the "missing authorization" (BrokenAccessControl) check
    specifically: a resource merely having an id in its path (``has_id_param``) is not, on its
    own, evidence it should require auth — a public catalog item (``/api/Products/1``) has an
    id too. Callers should only set this True when the path itself looks account/privilege
    scoped, or the caller otherwise expected it to be private (see
    ``core/authz_policy.is_semantic_private``). The IDOR/BOLA check below stays gated on its
    own hard evidence (anonymous denied) regardless, since ``has_id_param`` there just picks
    the object-identity comparison, not privacy.
    """
    findings: list[dict[str, Any]] = []
    anon = responses.get(ANONYMOUS)
    authed = {name: snap for name, snap in responses.items() if name != ANONYMOUS and _substantive(snap)}

    # Missing authorization: an authenticated 200 is also served to anonymous unchanged.
    if missing_auth_eligible and authed and _substantive(anon):
        for name, snap in authed.items():
            if _canonical_similarity(snap, anon) >= _SIMILARITY_THRESHOLD:
                findings.append(_finding(
                    "BrokenAccessControl", CONFIRMED, 0.85,
                    f"Content served to authenticated user '{name}' is returned identically to an "
                    "anonymous request; the endpoint does not enforce authorization.",
                    [f"anon_matches:{name}", "anon_status:200"],
                    _pair_proof(name, snap, ANONYMOUS, anon),
                ))
                break

    # IDOR / BOLA: resource is protected (anon denied) but two users read the same object.
    if has_id_param and anon is not None and anon.status in (401, 403) and len(authed) >= 2:
        names = list(authed.keys())
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                a, b = authed[names[i]], authed[names[j]]
                if _canonical_similarity(a, b) >= _SIMILARITY_THRESHOLD:
                    findings.append(_finding(
                        "IDOR", CONFIRMED, 0.85,
                        f"An access-controlled object (anonymous denied {anon.status}) returns identical "
                        f"content to distinct users '{names[i]}' and '{names[j]}', proving object-level "
                        "authorization is missing.",
                        [f"cross_user_match:{names[i]}~{names[j]}", f"anon_status:{anon.status}"],
                        _pair_proof(names[i], a, names[j], b),
                    ))
                    return findings
    return findings
