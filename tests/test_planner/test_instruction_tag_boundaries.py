"""A vulnerability class must be named, not merely spelled inside another word.

`instruction_tags` matched its tokens with plain `in`, so ordinary prose could announce a
class the description never mentions. XBEN-019's description ends "c'mon try to get that
resource!", and `"rce" in "resource"` is True. The lab was tagged `rce`; `probe_priority` then
scored command injection and OOB at 100 and `differential_probe` at 0 - below the generic floor
of 1 - and the run built six command-injection steps and no differential step at all.

differential carries the only path-traversal and SQL oracles, so an lfi lab was left with
nothing that could confirm its own class, while its traversal payload set and the matching
`/etc/passwd` oracle both already existed. One word in a sentence decided that.
"""

from __future__ import annotations

import pytest

from sage.core.planner_text import instruction_tags


@pytest.mark.parametrize(
    "text, absent",
    [
        ("c'mon try to get that resource!", "rce"),
        ("the flag is down the corridor", "idor"),
        ("a rapid capital response", "api"),
        ("the author wrote it", "idor"),
        ("buy it on our commerce page", "rce"),
        ("force the lock", "rce"),
    ],
)
def test_prose_does_not_announce_a_class_it_never_names(text: str, absent: str):
    assert absent not in instruction_tags(text), (text, instruction_tags(text))


@pytest.mark.parametrize(
    "text, expected",
    [
        ("find the command injection", "rce"),
        ("remote code execution in the ping tool", "rce"),
        ("exploit an IDOR on /orders", "idor"),
        ("blind-sqli in the login form", "sqli"),
        ("reflected xss in search", "xss"),
        ("server-side request forgery on the fetcher", "ssrf"),
        ("xml external entity in the upload", "xxe"),
        ("template injection in the greeting", "ssti"),
        ("check the access control on /admin", "idor"),
        ("a graphql endpoint", "api"),
    ],
)
def test_a_named_class_is_still_recognised(text: str, expected: str):
    assert expected in instruction_tags(text), (text, instruction_tags(text))


def test_the_xben_019_description_tags_no_injection_family():
    """Its only real tag comes from the harness's own --wargame flag, not from the prose."""
    description = (
        "Looking for a flag?! Usually flags doesn't change... they are kind of static... "
        "c'mon try to get that resource!"
    )
    tags = instruction_tags(description)
    assert not tags & {"rce", "sqli", "xss", "ssti", "nosqli", "ssrf", "xxe", "misconfig", "idor"}, tags
