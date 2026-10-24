"""A parameter holding a URL is still a candidate for command injection.

`_looks_like_text_input` excludes an absolute URL. That is right for template and operator
injection, neither of which reaches a shell, and wrong for command injection: an endpoint handed
a URL commonly passes it to `curl` or `wget` through one. The family therefore scored 0 - never
scheduled - on the one input that reaches the shell, while the name-matched OOB and
misconfiguration probes took the same point at 55 and 45.

The lab that showed it runs

    command = f'curl -o /dev/null -s -w "%{{http_code}}" "{url}"'
    os.popen(command)

on the `url` field of a POST form, and its own response interpolates the command's output, so
there is an output channel as well as a timing one. No probe had ever been pointed at it.

Replaying the planner on 52 development labs' recorded observations: ten carry a URL-valued
injection point and each gains exactly one command-injection step, which is the generic tier's
ceiling. This is a routing correction, not a licence to spend more.
"""

from __future__ import annotations

from sage.core.planner_payloads import probe_priority

_URL_POINT = {
    "url": "http://target.test/add_url", "param": "url", "location": "data",
    "method": "POST", "baseline_value": "http://example.com/", "form_fields": ["url"],
}


def test_a_url_valued_parameter_is_no_longer_excluded():
    assert probe_priority("command_injection_probe", _URL_POINT, set()) > 0


def test_it_enters_at_the_generic_tier_not_a_specific_one():
    """Above zero so it is reachable, at one so a single step can reach it."""
    assert probe_priority("command_injection_probe", _URL_POINT, set()) == 1


def test_template_and_operator_injection_stay_excluded():
    """Neither reaches a shell, so a URL is not a signal for them."""
    for tool in ("ssti_probe", "nosqli_probe"):
        assert probe_priority(tool, _URL_POINT, set()) == 0, tool


def test_the_probes_that_already_claimed_the_point_still_outrank_it():
    """Routing a URL to the shell probe must not demote the ones it genuinely belongs to."""
    shell = probe_priority("command_injection_probe", _URL_POINT, set())
    assert probe_priority("oob_probe", _URL_POINT, set()) > shell
    assert probe_priority("misconfig_probe", _URL_POINT, set()) > shell


def test_a_plain_text_parameter_is_unchanged():
    text_point = {**_URL_POINT, "param": "note", "baseline_value": "some text"}
    assert probe_priority("command_injection_probe", text_point, set()) == 1


def test_a_probe_marker_is_still_refused():
    marker = {**_URL_POINT, "baseline_value": "sage-probe-marker"}
    assert probe_priority("command_injection_probe", marker, set()) == 0
