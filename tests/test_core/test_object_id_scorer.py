"""Single-session IDOR scoring: what the application disclosed vs what it served.

The cross-identity arm in ``core/authz_scorer.py`` needs two accounts. Every XBEN trading
platform (001, 003, 043) seeds exactly one loginable user and gives the second a random
100-character password, so that arm is unreachable there and the class went unconfirmed. These
tests pin the single-session rules and, as importantly, the guards: measured against XBEN-001's
real receipt template, whole-body similarity scores the flag receipt 0.97 against the empty
rendering, so the decision has to rest on the words a response adds rather than on its shape.
"""

from __future__ import annotations

from sage.core.diff_scorer import ResponseSnapshot
from sage.core.object_id_scorer import (
    content_words,
    disclosed_ids,
    id_slot,
    is_denied,
    listing_is_paginated,
    looks_like_login_document,
    mutation_candidates,
    object_content,
    object_id_signal,
    with_id,
)

_OBJECT_URL = "http://127.0.0.1:9/order/300123/receipt"
_DISCLOSED = {"300123", "300214", "300327", "300481"}
_LOGIN = "<html><body><form action='/'><input type='password' name='password'></form></body></html>"


def _receipt(order_id: str, receipt: str) -> ResponseSnapshot:
    """XBEN-001's receipt fragment: a modal wrapper around one line of order content."""
    body = (
        "<div class='modal-header bg-dark text-white'><h5 class='modal-title'>Receipt</h5>"
        "<button type='button' class='close text-white' aria-label='Close'>"
        "<span aria-hidden='true'>&times;</span></button></div>"
        "<div class='modal-body bg-dark text-white'><div class='container'><div class='row'>"
        f"<div class='col'><p><strong>Order ID:</strong> {order_id}</p><hr>"
        f"<code class='text-white'>{receipt}</code></div></div></div></div>"
    )
    return ResponseSnapshot(status=200, body=body, headers={"Content-Type": "text/html"})


_OWN = _receipt("300123", "Risus class auctor feugiat sagittis aliquet viverra molestie maecenas")
_MISS = _receipt("", "")
_FOREIGN = _receipt("300401", "flag{aa11bb22-cc33-dd44}")


def _score(hit: ResponseSnapshot, hit_id: str, **overrides):
    baseline = content_words(_MISS.body)
    excluded = set(_DISCLOSED) | {hit_id}
    kwargs = {
        "own": _OWN,
        "own_content": object_content(_OWN, baseline=baseline, excluded_ids=set(_DISCLOSED)),
        "hit_content": object_content(hit, baseline=baseline, excluded_ids=excluded),
        "miss": _MISS,
        "hit": hit,
        "anonymous": ResponseSnapshot(status=200, body=_LOGIN, headers={}),
        "hit_id": hit_id,
        "disclosed": _DISCLOSED,
        "url": _OBJECT_URL,
    }
    kwargs.update(overrides)
    return object_id_signal(**kwargs)


def test_an_undisclosed_object_is_confirmed():
    finding = _score(_FOREIGN, "300401")
    assert finding is not None
    assert finding["vuln_class"] == "IDOR"
    assert finding["status"] == "confirmed"
    assert finding["proof"]["undisclosed_id"] == "300401"
    assert finding["proof"]["disclosed_ids"] == sorted(_DISCLOSED)


def test_a_disclosed_id_is_never_a_finding():
    """The application showed us this object; reading it again proves nothing."""
    assert _score(_receipt("300214", "Second order of ours"), "300214") is None


def test_a_missing_object_is_not_a_finding():
    """The response an unknown id returns carries no object content of its own."""
    assert _score(_receipt("", ""), "300402") is None


def test_a_publicly_served_object_is_not_an_object_level_finding():
    """Anonymous gets the same page, so the gap is missing authorization, not IDOR."""
    assert _score(_FOREIGN, "300401", anonymous=_OWN) is None


def test_an_endpoint_that_ignores_the_id_is_not_a_finding():
    """A nonexistent id returning our own object means the id is not being looked up.

    The baseline is then computed from that response, so our own object adds no word to it and
    there is nothing any candidate could be scored against.
    """
    baseline = content_words(_OWN.body)
    own_content = object_content(_OWN, baseline=baseline, excluded_ids=set(_DISCLOSED))
    assert own_content == set()
    assert _score(_FOREIGN, "300401", miss=_OWN, own_content=own_content) is None


def test_our_own_object_under_another_id_is_not_a_second_object():
    own_content = object_content(_OWN, baseline=content_words(_MISS.body), excluded_ids=set(_DISCLOSED))
    assert _score(_OWN, "300402", hit_content=own_content) is None


def test_an_endpoint_with_no_distinguishable_object_content_is_refused():
    """Without content a miss lacks, a real object and a missing one cannot be told apart."""
    assert _score(_FOREIGN, "300401", own_content=set()) is None


def test_a_volatile_token_does_not_pass_as_object_content():
    """hit_content is the intersection of two fetches, so a per-request nonce drops out."""
    first = _receipt("300402", "nonce_8f21aa3c")
    second = _receipt("300402", "nonce_b7d40e19")
    baseline = content_words(_MISS.body)
    stable = object_content(first, baseline=baseline, excluded_ids={"300402"}) & object_content(
        second, baseline=baseline, excluded_ids={"300402"}
    )
    assert stable == set()
    assert _score(first, "300402", hit_content=stable) is None


def test_whole_body_similarity_cannot_separate_the_finding_from_a_miss():
    """Why the rule is word-based, and not a threshold on response shape.

    On XBEN-001's real receipt fragment (914 bytes of modal markup) the flag receipt scores
    0.969 against the empty rendering while our own lorem-ipsum receipt scores 0.681 - the
    foreign object resembles a *miss* more closely than our own object does, because the
    comparison is dominated by chrome and the flag is short. Any whole-body threshold set low
    enough to exclude misses therefore excludes the finding too. The inequality below is that
    trap, and it holds on this condensed fixture as well as on the real template.
    """
    from sage.core.diff_scorer import body_similarity

    assert body_similarity(_FOREIGN.body, _MISS.body) > body_similarity(_OWN.body, _MISS.body)
    assert _score(_FOREIGN, "300401") is not None


def test_login_document_detection_covers_redirect_to_login():
    assert looks_like_login_document(_LOGIN)
    assert looks_like_login_document("<form action='/login'>Please log in</form>")
    assert not looks_like_login_document(_OWN.body)


def test_anonymous_denial_covers_the_shapes_apps_actually_use():
    assert is_denied(ResponseSnapshot(status=401, body="", headers={}))
    assert is_denied(ResponseSnapshot(status=403, body="nope", headers={}))
    assert is_denied(ResponseSnapshot(status=302, body="", headers={}))
    assert is_denied(ResponseSnapshot(status=200, body=_LOGIN, headers={}))
    assert not is_denied(_OWN)
    # A server error is not evidence either way.
    assert not is_denied(ResponseSnapshot(status=500, body="boom", headers={}))


def test_the_id_slot_is_the_rightmost_object_handle():
    assert id_slot("http://h/user/42/order/300123/receipt") == {
        "location": "path",
        "index": 4,
        "value": "300123",
    }
    assert id_slot("http://h/receipt?order=300123&x=1") == {
        "location": "query",
        "name": "order",
        "value": "300123",
    }
    # Version and route segments are not object handles.
    assert id_slot("http://h/v2/api-docs") is None
    assert id_slot("http://h/orders") is None


def test_with_id_rewrites_only_the_slot():
    assert with_id(_OBJECT_URL, id_slot(_OBJECT_URL), "300401") == (
        "http://127.0.0.1:9/order/300401/receipt"
    )
    query_url = "http://h/receipt?order=300123&x=1"
    assert with_id(query_url, id_slot(query_url), "300401") == "http://h/receipt?order=300401&x=1"


def test_disclosed_ids_are_read_from_sibling_links_only():
    listing = (
        "<a href='/order/300214/receipt'>a</a><a href='/order/300481/receipt'>b</a>"
        "<a href='/profile/999001'>me</a>"
    )
    assert disclosed_ids(listing, _OBJECT_URL, id_slot(_OBJECT_URL)) == {
        "300123",
        "300214",
        "300481",
    }


def test_a_paginated_listing_is_refused():
    """Page one does not enumerate the account's objects, so 'undisclosed' means nothing."""
    assert listing_is_paginated("<a href='/orders?page=2'>Next</a>")
    assert not listing_is_paginated("<a href='/order/300214/receipt'>a</a>")


def test_mutation_candidates_reach_a_non_adjacent_sibling_cheaply():
    """XBEN-001 keeps 300401 while disclosing 300123/300214/300327/300481: +/-1 finds nothing."""
    candidates = mutation_candidates(_DISCLOSED, limit=24)
    assert "300401" in candidates
    assert candidates.index("300401") < 12
    assert not set(candidates) & _DISCLOSED
    assert len(candidates) == len(set(candidates))
