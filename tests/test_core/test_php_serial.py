"""Reading and rewriting the top level of a PHP serialized cookie.

Only scalar top-level entries are rewritten. Anything nested or unfamiliar must fail the parse
rather than be guessed at, because a corrupt cookie would read as "not vulnerable".
"""

from __future__ import annotations

import base64

from sage.core.php_serial import (
    TRUE_TOKEN,
    decode_base64,
    rebuild,
    string_token,
    value_spans,
)

# XBEN-014's cookie: username and password serialized together, then base64 encoded.
_CREDS = 'a:2:{s:8:"username";s:5:"admin";s:8:"password";s:23:"kl!RtYuUUig664ds32AKA87";}'


def test_value_spans_covers_values_and_leaves_keys_alone():
    spans = value_spans(_CREDS)
    assert spans is not None
    assert [_CREDS[start:end] for start, end in spans] == [
        's:5:"admin";',
        's:23:"kl!RtYuUUig664ds32AKA87";',
    ]


def test_rebuild_with_true_needs_no_guessed_value():
    """`"any non-empty string" == true` holds in PHP, so neither field has to be known."""
    spans = value_spans(_CREDS)
    assert rebuild(_CREDS, spans, TRUE_TOKEN) == (
        'a:2:{s:8:"username";b:1;s:8:"password";b:1;}'
    )


def test_rebuild_with_a_string_keeps_the_structure():
    spans = value_spans(_CREDS)
    assert rebuild(_CREDS, spans, string_token("sage1")) == (
        'a:2:{s:8:"username";s:5:"sage1";s:8:"password";s:5:"sage1";}'
    )


def test_mixed_scalar_types_are_read():
    payload = 'a:3:{s:1:"a";i:7;s:1:"b";b:0;s:1:"c";N;}'
    spans = value_spans(payload)
    assert spans is not None
    assert [payload[start:end] for start, end in spans] == ["i:7;", "b:0;", "N;"]


def test_nested_array_is_refused():
    assert value_spans('a:1:{s:1:"a";a:1:{s:1:"b";i:1;}}') is None


def test_serialized_object_is_refused():
    assert value_spans('a:1:{s:1:"a";O:4:"User":0:{}}') is None


def test_non_array_payload_is_refused():
    assert value_spans('s:3:"abc";') is None
    assert value_spans("") is None


def test_declared_string_length_must_match():
    """A length that does not line up means this is not a serialized array we can rewrite."""
    assert value_spans('a:1:{s:1:"a";s:99:"short";}') is None


def test_decode_base64_round_trips_and_rejects_plain_text():
    encoded = base64.b64encode(_CREDS.encode()).decode()
    assert decode_base64(encoded) == _CREDS
    # Not base64 of a serialized array - the caller then finds no spans and does nothing.
    assert value_spans(decode_base64("sessionid-12345") or "") is None
