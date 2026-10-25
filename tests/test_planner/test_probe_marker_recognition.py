"""A value this tool sent must be recognised as ours, whatever separator it used.

The marker list held only the underscore spellings - `sage_reflect`, `sage_diff`,
`sage_marker` - while probes also emit hyphenated ones: `sage-open-redirect`,
`sage-redirect-check`, `sage-cors-check`, `sage-host-check`. A hyphenated payload therefore
read as ordinary target content, and any URL carrying it was followed like a real discovery.

Measured on one lab: the open-redirect probe appended
`next=https://example.com/sage-open-redirect` to the login path, that URL was recorded as an
endpoint, the login form rendered on it inherited the query, and **24 of the run's 43 form
submissions went to a URL carrying this tool's own payload** - while the real profile page,
behind which the lab's actual vulnerability sits, was never requested once. The scanner spent
its budget chasing its own tail.

`quick_focus` consults this predicate before anything else, so recognising the marker is what
stops the chase.
"""

from __future__ import annotations

import pytest

from sage.core.planner_payloads import is_probe_marker


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com/sage-open-redirect",
        "http://h/login.php?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect",
        "http://h/login.php?next=https://example.com/sage-open-redirect",
        "sage-redirect-check",
        "sage-cors-check",
        "sage-host-check",
        "SAGE_REFLECT_7x7",
        "SAGE_DIFF_MARK7",
        "sage_marker",
        "<sage-browser>",
        "{{payload}}",
    ],
)
def test_our_own_payloads_are_recognised(value: str):
    assert is_probe_marker(value), value


@pytest.mark.parametrize(
    "value",
    [
        "http://h/message-board",
        "http://h/usage_report",
        "http://h/passage-of-time",
        "sagebrush",
        "sage",
        "http://h/api/get_favorite_restaurants.php?userId=5",
        "http://h/profile.php",
        "",
    ],
)
def test_target_content_containing_sage_is_not_ours(value: str):
    """`message`, `passage` and `usage_report` all contain the four letters.

    `usage_report` is the one that would match without the lookbehind, and dropping it would
    silently remove a legitimate endpoint from discovery.
    """
    assert not is_probe_marker(value), value


def test_a_percent_encoded_marker_inside_a_query_is_recognised():
    """A marker reaches us inside a query string far more often than on its own."""
    assert is_probe_marker("/login.php?next=https%3A%2F%2Fexample.com%2Fsage%2Dopen%2Dredirect")


def test_the_focus_filter_refuses_a_marker_bearing_url():
    """quick_focus checks this first, which is what stops the self-chase."""
    from sage.core.planner_followups import WebFollowupBuilder

    builder = object.__new__(WebFollowupBuilder)
    builder.scan_mode = "quick"
    builder.focus_path = "/"
    assert builder.quick_focus("http://h/profile.php") is True
    assert builder.quick_focus("http://h/login.php?next=https://example.com/sage-open-redirect") is False
