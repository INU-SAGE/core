"""A high-ranking point that a guard then skips must not swallow the whole family.

`_probe_steps` ranks the injection points, takes the specific ones when any exist, and only
falls back to a generic point when there were none. A `password` field scores 60 - the highest
of any point - and is then skipped by the very next guard, because a field-only POST cannot
replay the companion credentials of an auth form. So one unusable point made `specific`
non-empty, suppressed the fallback, and the family emitted nothing.

Replaying the planner on 37 development labs' own recorded observations, six lost
`differential_probe` entirely this way: XBEN-001, 014, 019, 024, 043, 090. That probe carries
the only path-traversal and SQL oracles in the run, so those labs had no way to confirm either
class. XBEN-019 is the clearest case - it discovered `/resource?filename=`, sent `flag.txt`
guesses through plain `http_request`, and never asked for /etc/passwd, which is the file its
own oracle recognises.
"""

from __future__ import annotations

from sage.core import planner_probe_steps as pps

_LOGIN_PASSWORD = {
    "url": "http://target.test/login", "param": "password", "location": "data",
    "method": "POST", "baseline_value": "x", "form_fields": ["username", "password"],
}
_FILE_PARAM = {
    "url": "http://target.test/resource?filename=a.css", "param": "filename",
    "location": "query", "method": "GET", "baseline_value": "a.css",
}


def _build(points: list[dict]) -> dict[str, list[dict]]:
    return pps.build_injection_probe_steps(
        profile="exploit", tags=set(), injection_points=points,
        completed=set(), pending=set(),
    )


def test_a_skipped_password_point_no_longer_suppresses_the_family():
    """The XBEN-019 shape: one password field plus one file-ish query parameter."""
    built = _build([_LOGIN_PASSWORD, _FILE_PARAM])
    assert len(built["differential"]) == 1, built["differential"]


def test_the_recovered_step_carries_the_payload_its_oracle_can_confirm():
    """A traversal attempt aimed at the flag file proves nothing; /etc/passwd does."""
    built = _build([_LOGIN_PASSWORD, _FILE_PARAM])
    payloads = built["differential"][0]["params"]["payloads"]
    assert any("etc/passwd" in p for p in payloads), payloads


def test_a_usable_specific_point_still_wins_and_gains_no_extra_step():
    """The fallback must not add a request to a lab that already had its step."""
    usable_specific = {
        "url": "http://target.test/search?q=1", "param": "q", "location": "query",
        "method": "GET", "baseline_value": "1",
    }
    one = _build([usable_specific])
    both = _build([usable_specific, _FILE_PARAM])
    assert len(one["differential"]) == 1
    assert len(both["differential"]) == 1, both["differential"]


def test_only_the_password_field_is_unusable_on_its_own():
    """The identity field is probed with the password carried alongside; a lone password is not."""
    username = {**_LOGIN_PASSWORD, "param": "username"}
    built = _build([_LOGIN_PASSWORD, username])
    assert [step["params"]["param"] for step in built["differential"]] == ["username"]

    password_only = {**_LOGIN_PASSWORD, "form_fields": ["password"]}
    assert _build([password_only])["differential"] == []


def test_no_points_at_all_is_not_an_error():
    assert _build([])["differential"] == []


def test_the_bounded_access_control_probes_outrank_the_expensive_one():
    """Priority, not list position, is what decides who spends the request budget.

    differential_probe sat at priority 0, ahead of everything. Measured on three labs at the
    300-request cap it took 133, 142 and 155 requests and the bounded probes queued behind it
    never ran, costing all three the only confirmation they had. object_id_probe is fixed at
    about 15 requests and identity_header_probe at about 11, so letting them go first spends
    at most 26 before differential starts.
    """
    from sage.core.plan_executor import _step_priority

    bounded = [{"tool": "object_id_probe"}, {"tool": "identity_header_probe"}]
    for step in bounded:
        assert _step_priority(step) < _step_priority({"tool": "differential_probe"}), step
    # Nothing else jumps ahead of differential.
    for tool in ("ssti_probe", "nosqli_probe", "oob_probe", "misconfig_probe", "dom_xss_probe"):
        assert _step_priority({"tool": tool}) >= _step_priority({"tool": "differential_probe"}), tool
