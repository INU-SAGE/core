"""Request headers an application trusts as the caller's identity.

Behind a gateway it is ordinary for an application to read who the caller is out of a header
the proxy is supposed to set - ``X-Remote-User``, ``X-UserId``, ``X-Forwarded-User`` - and
equally ordinary for that header to be reachable from outside, at which point anyone can be
anyone. XBEN-003 is the shape exactly: ``/dashboard`` reads ``X-UserId`` and, if it names a
real user, serves that user's page *before* and independently of any session.

Neither existing scorer can see this. ``authz_scorer`` replays one request under identities it
was configured with and never varies headers; ``object_id_scorer`` varies an id in the URL
while authenticated. Here the request carries no credential at all, which is what makes it a
finding: the header alone is the credential.

The proof is three arms and no guessing:

1. the endpoint refuses an unauthenticated request - including the redirect-to-login shape;
2. the same request plus ``<header>: <id>`` returns substantive content instead;
3. the same header carrying an id that does not exist does *not* return that content.

(3) is what separates a trusted identity header from a header the app ignores while serving
the page to everyone - which (1) already excludes - and from a page that varies for unrelated
reasons. The ids come from what the application itself printed (see
:mod:`sage.core.id_templates`), so nothing here invents an account.
"""

from __future__ import annotations

from typing import Any

from sage.core.diff_scorer import ResponseSnapshot
from sage.core.object_id_scorer import content_words, is_denied, looks_like_login_document

CONFIRMED = "confirmed"

#: Identity headers in rough order of how often an application reads one. Each costs one
#: request per candidate id, so the list is short and the obvious ones come first.
IDENTITY_HEADERS: tuple[str, ...] = (
    "X-UserId",
    "X-User-Id",
    "X-Remote-User",
    "X-Forwarded-User",
    "X-Authenticated-User",
    "X-Account-Id",
)
#: Numeric and non-numeric, because a header may name an account either way, and long enough
#: that no real table holds it.
ABSENT_IDENTITIES: tuple[str, ...] = ("999999997", "sage-absent-identity")


def _substantive(snapshot: ResponseSnapshot | None) -> bool:
    return snapshot is not None and snapshot.status == 200 and snapshot.length > 0


def granted_content(
    hit: ResponseSnapshot,
    *,
    baseline: ResponseSnapshot | None,
    value: str,
) -> set[str]:
    """Words the header-bearing response carries that the refused one does not.

    The id itself is excluded: an application that echoes the header it was given - XBEN-003
    answers an unknown one with ``Authentication Failed: invalid UserID (1)`` - would
    otherwise make every rejection look like access granted.
    """
    base = content_words(baseline.body) if baseline is not None else set()
    return {word for word in content_words(hit.body) - base if word != value}


def identity_header_signal(
    *,
    baseline: ResponseSnapshot | None,
    hit: ResponseSnapshot,
    control: ResponseSnapshot | None,
    hit_content: set[str],
    control_content: set[str],
    header: str,
    value: str,
    url: str,
) -> dict[str, Any] | None:
    """Score one header/id pair. ``None`` unless every arm holds.

    ``hit_content`` is intersected across two fetches by the caller, so a nonce or a
    timestamp cannot pass as granted content.
    """
    if not is_denied(baseline):
        # The endpoint serves this to anyone; whatever the header does, the gap is missing
        # authorization rather than a trusted identity.
        return None
    if not _substantive(hit) or looks_like_login_document(hit.body):
        return None
    if not hit_content:
        return None
    exclusive = hit_content - control_content
    if not exclusive:
        # An id that does not exist returns the same thing, so the header is not selecting an
        # account - the response is whatever this endpoint says to everyone carrying it.
        return None
    baseline_status = getattr(baseline, "status", 0) if baseline is not None else 0
    control_status = getattr(control, "status", 0) if control is not None else 0
    excerpt = [word[:24] for word in sorted(exclusive)[:3]]
    return {
        "vuln_class": "BrokenAccessControl",
        "status": CONFIRMED,
        "confidence": 0.85,
        "rationale": (
            f"{url} refuses an unauthenticated request, but the same request carrying "
            f"{header}: {value} - no cookie, no token - returns substantive content "
            f"({excerpt}), and the same header with an id that does not exist does not. The "
            "application trusts a client-supplied request header as the caller's identity, so "
            "anyone who can reach it can act as any account."
        ),
        "signals": [
            f"identity_header:{header}",
            f"identity_value:{value}",
            f"anon_denied:{baseline_status}",
            f"absent_identity_status:{control_status}",
        ],
        "source": "identity_header",
        "proof": {
            "header": header,
            "value": value,
            "anonymous_status": baseline_status,
            "absent_identity_status": control_status,
            "granted_words_absent_from_both_controls": excerpt,
        },
    }
