"""Deterministic object-id enumeration scorer: the canonical IDOR shape.

``core/authz_scorer.py`` proves object-level authorization is missing by replaying one request
under *two* authenticated identities. That needs two accounts, and most targets only hand out
one - every XBEN trading-platform lab seeds a single loginable user and gives the second a
random 100-character password - so the cross-user arm can never fire there. This module proves
the same class from a single session, the way a human does it:

1. the object endpoint is **access-controlled** - anonymous is bounced to a login document;
2. the account's own objects are **enumerated by the application itself**, in a listing page it
   was served, so we know which ids were disclosed to us;
3. the id is **honoured** by the backend - a nonexistent id does not return our own object,
   so the endpoint is actually looking the value up;
4. an id that was **never disclosed to this account** returns object content that is stable
   across two fetches, absent from the missing-object baseline, and different from our own.

(4) against (2) is the part that makes this a finding rather than a guess: the application told
us what we own, and the endpoint served us something outside that set. (1) and (3) are the
false-positive guards - a public page fails (1), and an endpoint that ignores the id fails (3).

A paginated listing is refused outright: page 1 of a listing does not enumerate the account's
objects, so an undisclosed id may simply be the account's own object on page 2.

No flag, no marker, no secret: the claim is the authorization gap, and the evidence is the pair
of canonical response digests plus the disclosed-id set.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from sage.core.diff_scorer import ResponseSnapshot, body_similarity
from sage.core import id_templates
from sage.core.response_evidence import canonical_body

CONFIRMED = "confirmed"
_SIMILARITY_THRESHOLD = 0.9
# A numeric id worth enumerating. One- and two-digit values are excluded: `/v2/api-docs` and
# `/api/1/health` are version and route segments, not object handles, and mutating them walks
# into unrelated routes rather than sibling objects.
_NUMERIC_ID = re.compile(r"^\d{3,18}$")
_PAGINATION_MARKERS = (
    "?page=",
    "&page=",
    "?offset=",
    "&offset=",
    'rel="next"',
    "rel='next'",
    ">next<",
    ">more<",
    "pagination",
    "page-link",
)
_PASSWORD_INPUT = re.compile(r"<input[^>]*type\s*=\s*['\"]?password", re.IGNORECASE)
_LOGIN_HINTS = ("sign in", "signin", "log in", "login", "incorrect password", "please log in")


def looks_like_login_document(body: str) -> bool:
    """A login page, which is how almost every session-based app denies an anonymous request.

    ``authz_scorer`` only credits a 401/403 as "anonymous denied". Flask's ``redirect(
    url_for('login'))`` and PHP's ``header('Location: /login.php')`` are the overwhelmingly
    common forms, and a runner that follows redirects sees 200 for both, so status alone reads
    an access-controlled endpoint as public. A password input is unambiguous evidence that what
    came back is a credential prompt rather than the object that was asked for.
    """
    text = str(body or "")
    if not text:
        return False
    if _PASSWORD_INPUT.search(text):
        return True
    lowered = text.lower()
    # Without a password field, require a login *form*: the words alone appear in any nav bar.
    return "<form" in lowered and any(hint in lowered for hint in _LOGIN_HINTS)


def _substantive(snapshot: ResponseSnapshot | None) -> bool:
    return snapshot is not None and snapshot.status == 200 and snapshot.length > 0


def is_denied(snapshot: ResponseSnapshot | None) -> bool:
    """Anonymous access was refused: a hard status, or a login document served instead."""
    if snapshot is None:
        return True
    if snapshot.status in (401, 403) or 300 <= snapshot.status < 400:
        return True
    if snapshot.status >= 500 or snapshot.length == 0:
        # A server error proves nothing either way; refuse to build a finding on it.
        return False
    return looks_like_login_document(snapshot.body)


def _canonical(snapshot: ResponseSnapshot) -> Any:
    content_type = snapshot.headers.get("content-type", snapshot.headers.get("Content-Type", ""))
    return canonical_body(snapshot.body, content_type)


def similarity(left: ResponseSnapshot, right: ResponseSnapshot) -> float:
    return body_similarity(_canonical(left).text, _canonical(right).text)


def id_slot(url: str) -> dict[str, Any] | None:
    """Locate the object id in ``url``: a numeric path segment, else a numeric query value.

    Returns ``{"location", "index"|"name", "value"}``. The rightmost numeric path segment wins,
    because `/user/42/order/300123` identifies the order, not the user.
    """
    parsed = urlparse(url)
    segments = [segment for segment in parsed.path.split("/")]
    for index in range(len(segments) - 1, -1, -1):
        if _NUMERIC_ID.match(segments[index] or ""):
            return {"location": "path", "index": index, "value": segments[index]}
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        if _NUMERIC_ID.match(value or ""):
            return {"location": "query", "name": name, "value": value}
    return None


def with_id(url: str, slot: dict[str, Any], value: str) -> str:
    """Rebuild ``url`` with the id slot set to ``value``, leaving everything else untouched."""
    parsed = urlparse(url)
    if slot.get("location") == "path":
        segments = parsed.path.split("/")
        index = int(slot["index"])
        if not 0 <= index < len(segments):
            return url
        segments[index] = value
        return parsed._replace(path="/".join(segments)).geturl()
    name = str(slot.get("name", ""))
    pairs = [
        (key, value if key == name else held)
        for key, held in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    query = "&".join(f"{key}={held}" for key, held in pairs)
    return parsed._replace(query=query).geturl()


def _sibling_pattern(url: str, slot: dict[str, Any]) -> re.Pattern[str]:
    """A regex matching the *same* endpoint with any id, as it would appear in a listing's HTML."""
    parsed = urlparse(url)
    if slot.get("location") == "path":
        segments = parsed.path.split("/")
        index = int(slot["index"])
        parts = [re.escape(segment) for segment in segments]
        parts[index] = r"(\d{3,18})"
        return re.compile("/".join(parts))
    name = str(slot.get("name", ""))
    return re.compile(re.escape(name) + r"=(\d{3,18})")


def disclosed_ids(listing_body: str, url: str, slot: dict[str, Any]) -> set[str]:
    """Ids the application itself showed this account, read off a listing page it served.

    Sibling links are the obvious carrier, and the less obvious one is more common: a table
    whose rows open a detail view over XHR holds its ids in ``data-order-id`` attributes,
    hidden inputs or a JSON payload, and links to nothing. Over-collecting here is safe - an
    id counted as disclosed is one the probe will not claim - so every carrier is read.
    """
    body = str(listing_body or "")
    found = set(_sibling_pattern(url, slot).findall(body))
    found.update(id_templates.disclosed_identifiers(body, limit=64))
    found.add(str(slot.get("value", "")))
    return {value for value in found if value}


def listing_is_paginated(listing_body: str) -> bool:
    lowered = str(listing_body or "").lower()
    return any(marker in lowered for marker in _PAGINATION_MARKERS)


def mutation_candidates(disclosed: set[str], *, digits: int = 3, limit: int = 24) -> list[str]:
    """Single-digit mutations of the disclosed ids, nearest digit position first.

    The ids an application hands out are rarely contiguous - XBEN-001 discloses 300123, 300214,
    300327 and 300481 to its account and keeps 300401 for another - so ``id +/- 1`` finds
    nothing. Varying one digit at a time does: 300481 with its tens digit set to 0 is 300401.
    Candidates are interleaved across the disclosed ids and across digit positions so a small
    budget still samples every id, and ids already disclosed are never re-requested.
    """
    ordered = sorted(disclosed)
    if not ordered:
        return []
    wheels: list[list[str]] = []
    for position in range(1, digits + 1):
        for base in ordered:
            if len(base) < position:
                continue
            index = len(base) - position
            wheel = [
                base[:index] + digit + base[index + 1 :]
                for digit in "0123456789"
                if digit != base[index]
            ]
            wheels.append([value for value in wheel if value not in disclosed])
    candidates: list[str] = []
    seen: set[str] = set()
    for row in range(9):
        for wheel in wheels:
            if row >= len(wheel):
                continue
            value = wheel[row]
            if value in seen:
                continue
            seen.add(value)
            candidates.append(value)
            if len(candidates) >= limit:
                return candidates
    return candidates


_MIN_CONTENT_WORD = 4
_WORD_RE = re.compile(r"[A-Za-z0-9_{}@.:-]{%d,}" % _MIN_CONTENT_WORD)


def content_words(body: str) -> set[str]:
    """Words long enough to carry object content, as opposed to markup punctuation."""
    return set(_WORD_RE.findall(str(body or "")))


def object_content(
    snapshot: ResponseSnapshot,
    *,
    baseline: set[str],
    excluded_ids: set[str],
) -> set[str]:
    """Words this response carries that a missing-object response does not.

    Whole-body similarity cannot separate a real object from a missing one when the template
    is mostly boilerplate: XBEN-001's receipt fragment is 914 bytes of modal markup around a
    one-line receipt, so the flag receipt scores 0.97 against the empty rendering and 0.89
    against our own - the comparison is dominated by the chrome and says nothing. The words a
    response adds to the missing-object baseline are exactly the object's content. Requested
    ids are excluded because an app that echoes the id it was given would otherwise make every
    miss look like a hit.
    """
    return {
        word
        for word in content_words(snapshot.body) - baseline
        if word not in excluded_ids
    }


def object_id_signal(
    *,
    own: ResponseSnapshot,
    own_content: set[str],
    hit_content: set[str],
    miss: ResponseSnapshot,
    hit: ResponseSnapshot,
    anonymous: ResponseSnapshot | None,
    hit_id: str,
    disclosed: set[str],
    url: str,
) -> dict[str, Any] | None:
    """Score one candidate against the control arms. ``None`` unless every guard holds.

    ``own_content`` / ``hit_content`` are the stable object words each response adds to the
    missing-object baseline (see :func:`object_content`); the caller computes them from two
    fetches apiece so a nonce or timestamp cannot pass as object content.
    """
    if hit_id in disclosed:
        return None
    if not _substantive(hit) or looks_like_login_document(hit.body):
        return None
    if not is_denied(anonymous):
        # The object is served to anyone, which is a missing-authorization finding for
        # authz_scorer to make and says nothing about object-level authorization.
        return None
    if not own_content:
        # Our own object adds no word a missing object does not. Either the endpoint is not
        # looking the id up at all - a nonexistent id came back as our own object, so nothing
        # it returns for any id can be attributed to that id - or it renders no content that
        # distinguishes a real object from a missing one. Both make every candidate unscorable.
        # This subsumes a whole-body similarity guard and, unlike one, is not dominated by
        # template chrome: on XBEN-001's receipt fragment a miss scores 0.94 against our own
        # order on the condensed fixture while differing in nine content words.
        return None
    if not hit_content:
        return None
    if hit_content == own_content:
        # Identical object content: we re-reached our own object under another id, not a
        # second one.
        return None
    anon_status = getattr(anonymous, "status", 0) if anonymous is not None else 0
    sample = sorted(hit_content - own_content)[:3]
    excerpt = [word[:24] for word in sample]
    return {
        "vuln_class": "IDOR",
        "status": CONFIRMED,
        "confidence": 0.85,
        "rationale": (
            f"{url} is access-controlled (anonymous denied) and object-scoped (a nonexistent id "
            f"returns a materially different response), yet id {hit_id} - which the application "
            f"never disclosed to this session, whose own ids are {sorted(disclosed)} - returns a "
            f"distinct object carrying content this account was never shown ({excerpt}). "
            "Object-level authorization is not enforced."
        ),
        "signals": [
            f"undisclosed_id:{hit_id}",
            f"disclosed_ids:{len(disclosed)}",
            f"anon_denied:{anon_status}",
            f"new_object_words:{len(hit_content - own_content)}",
        ],
        "source": "object_id",
        "proof": {
            "undisclosed_id": hit_id,
            "disclosed_ids": sorted(disclosed),
            "own_canonical_sha256": _canonical(own).sha256,
            "hit_canonical_sha256": _canonical(hit).sha256,
            "miss_canonical_sha256": _canonical(miss).sha256,
            "anonymous_status": anon_status,
            "object_words_absent_from_own": sample,
        },
    }
