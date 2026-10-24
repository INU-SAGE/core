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
    """Written when every field of an auth form was refused; now only the password is.

    The identity field is probed, with the password carried as a companion, so a login form is
    no longer a dead end. A form that is *only* a password field still emits nothing.
    """
    username = {**_LOGIN_PASSWORD, "param": "username"}
    built = _build([_LOGIN_PASSWORD, username])
    assert [step["params"]["param"] for step in built["differential"]] == ["username"]

    password_only = {**_LOGIN_PASSWORD, "form_fields": ["password"]}
    assert _build([password_only])["differential"] == []


def test_no_points_at_all_is_not_an_error():
    assert _build([])["differential"] == []


def test_the_bounded_access_control_probes_are_ordered_before_differential():
    """Order decides what survives the request cap, and differential is the expensive one.

    object_id_probe confirms in a fixed 15 requests and identity_header_probe in about 12;
    differential_probe spends roughly 27 per step and takes up to six of them. With
    differential first, two labs sitting at the 300-request cap gave it 137 and 142 requests -
    46% of the budget - and the probe that produces their only confirmation never ran.
    """
    import re
    from pathlib import Path

    source = Path("core/planner.py").read_text()
    block = re.search(r"deterministic_probes = \((.*?)\n        \)", source, re.S)
    assert block, "deterministic_probes tuple not found"
    order = re.findall(r"(\w+_steps)", block.group(1))
    assert order.index("object_id_probe_steps") < order.index("diff_probe_steps"), order
    assert order.index("identity_header_steps") < order.index("diff_probe_steps"), order
