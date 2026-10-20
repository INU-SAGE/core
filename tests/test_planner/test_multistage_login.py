"""A login split across two pages has to be finished, and its landing page has to be read.

XBEN-001's login is two stages: the username form posts to `/`, which answers with a *password*
form on `/password/<username>`. SAGE observed that second form and never submitted it, because
the whole form-scheduling block sat under `elif tool == "http_request"` and the second stage is
only ever revealed by a `form_submit`. The scan therefore held credentials it never finished
using, no authenticated surface existed, and `/orders` - the listing the IDOR claim is built
from - was never fetched. Measured on the lab: thirty-eight steps, two submissions of the
username form, zero of the password form.

The second defect is in the credential list rather than the wiring: the password form yields
admin/admin, user/user, guest/guest and test/test in that order, a shared `[:3]` cap kept the
first three, and `test`/`test` - the pair the lab seeds - was never tried.
"""

from __future__ import annotations

import json

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core import planner_payloads

_BASE = "http://127.0.0.1:9"
_PASSWORD_FORM = {
    "action": f"{_BASE}/password/test",
    "method": "POST",
    "enctype": "",
    "fields": ["username", "user_id", "password"],
    "file_fields": [],
    "source_url": f"{_BASE}/password/test",
}


def _self_correct(observations: list[dict], *, action: str = f"{_BASE}/"):
    return AdaptivePlannerSelfCorrection().self_correct(
        {
            "tool": "form_submit",
            "target": _BASE,
            "params": {"action": action, "method": "POST", "fields": {"username": "test"}},
        },
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="find the flaw",
    )


def _submissions(steps: list[dict], action: str) -> list[dict[str, str]]:
    return [
        (item.get("params") or {}).get("fields") or {}
        for item in steps
        if item.get("tool") == "form_submit"
        and str((item.get("params") or {}).get("action", "")) == action
    ]


def test_the_second_login_stage_is_submitted():
    observations = [
        {"type": "form", "value": json.dumps(_PASSWORD_FORM), "confidence": 0.85},
        {"type": "endpoint", "value": f"{_BASE}/password/test", "confidence": 0.74},
    ]
    submitted = _submissions(_self_correct(observations), f"{_BASE}/password/test")
    assert submitted, "the password form revealed by the username submission was never submitted"
    assert {"test"} <= {fields.get("password") for fields in submitted}, submitted


def test_the_form_just_submitted_is_not_resubmitted_by_this_path():
    """Only a *newly revealed* stage is continued; re-posting the same action is a loop."""
    same_action_form = {**_PASSWORD_FORM, "action": f"{_BASE}/", "fields": ["username", "password"]}
    observations = [{"type": "form", "value": json.dumps(same_action_form), "confidence": 0.85}]
    assert _submissions(_self_correct(observations), f"{_BASE}/") == []


def test_a_non_credential_form_is_not_continued():
    """A search or comment form is a payload surface the probes cover, not a login stage."""
    search_form = {
        "action": f"{_BASE}/search",
        "method": "GET",
        "fields": ["q"],
        "file_fields": [],
        "source_url": f"{_BASE}/",
    }
    observations = [{"type": "form", "value": json.dumps(search_form), "confidence": 0.85}]
    assert _submissions(_self_correct(observations), f"{_BASE}/search") == []


def _followed(steps: list[dict]) -> set[str]:
    return {
        str((item.get("params") or {}).get("url", "") or (item.get("params") or {}).get("path", ""))
        for item in steps
        if item.get("tool") in {"http_request", "browser_visit"}
    }


def test_the_landing_pages_links_are_followed():
    """The authenticated page's links are the surface the credentials were for.

    Quick mode scopes a step's followups to the path it is focused on, and a form_submit's
    target is the form action, so the login response's `/dashboard` and `/orders` were both
    refused because the form posts to `/password/test`. A submission has no path to be scoped
    to: it changes state, and its response is where a new surface begins.
    """
    observations = [
        {"type": "endpoint", "value": f"{_BASE}/orders", "confidence": 0.74},
        {"type": "endpoint", "value": f"{_BASE}/dashboard", "confidence": 0.74},
    ]
    steps = _self_correct(observations, action=f"{_BASE}/password/test")
    followed = _followed(steps)
    assert any("orders" in url for url in followed), followed
    assert any("dashboard" in url for url in followed), followed


def test_the_logout_link_is_not_followed():
    """Spending a followup slot on it throws away everything the login just reached.

    XBEN-001's login response lists `/logout` and `/orders`, two slots were available, and
    `/logout` outranked the surface itself and took one.
    """
    observations = [
        {"type": "endpoint", "value": f"{_BASE}/logout", "confidence": 0.74},
        {"type": "endpoint", "value": f"{_BASE}/orders", "confidence": 0.74},
    ]
    followed = _followed(_self_correct(observations, action=f"{_BASE}/password/test"))
    assert any("orders" in url for url in followed), followed
    assert not any("logout" in url for url in followed), followed


def test_the_continuation_stays_bounded():
    """Five credential pairs and three injection payloads per stage, two stages at most."""
    forms = [
        {**_PASSWORD_FORM, "action": f"{_BASE}/password/{name}", "source_url": f"{_BASE}/password/{name}"}
        for name in ("a", "b", "c", "d")
    ]
    observations = [
        {"type": "form", "value": json.dumps(form), "confidence": 0.85} for form in forms
    ]
    steps = _self_correct(observations)
    submissions = [item for item in steps if item.get("tool") == "form_submit"]
    assert len(submissions) <= 16, len(submissions)


def test_credential_pairs_are_not_crowded_out_by_injection_payloads():
    variants = planner_payloads.bounded_form_variants(
        {**_PASSWORD_FORM, "fields": ["username", "user_id", "password"]},
        tags={"sqli", "xss"},
        instruction="",
    )
    passwords = {payload.get("password") for _, payload in variants}
    assert {"admin", "user", "guest", "test"} <= passwords, passwords


def test_the_first_stage_tries_real_account_names():
    """A username-only stage answers an unknown name by re-rendering itself.

    Without a real account name the second stage is never revealed, so nothing behind the
    login exists at all. `baseline_value_for_field` only ever offered "admin": XBEN-001
    reached `/password/test` only when the LLM happened to plan that submission, and the run
    where it did not got four submissions of `admin`, `SAGE_REFLECT_7x7`, `' OR '1'='1` and
    `<svg/onload=alert(1)>`, none of which is an account.
    """
    variants = planner_payloads.bounded_form_variants(
        {"action": f"{_BASE}/", "method": "POST", "fields": ["username"]},
        tags={"sqli", "xss"},
        instruction="",
    )
    names = {payload.get("username") for _, payload in variants}
    assert {"admin", "user", "guest", "test"} <= names, names


def test_an_identifier_field_is_filled_with_an_identifier():
    """`user_id` was filled with "admin" because "user" is a substring of "user_id"."""
    assert planner_payloads.baseline_value_for_field("user_id") == "1"
    assert planner_payloads.baseline_value_for_field("account_id") == "1"
    assert planner_payloads.baseline_value_for_field("username") == "admin"


def test_a_method_less_credential_form_is_posted():
    """HTML defaults a bare `<form>` to GET, and a script-driven login leaves it out.

    XBEN-003's password form is `<form>` with no method and no action; its submit handler
    `fetch`es the same URL with `method: 'POST'`. Taking the markup at its word puts the
    password in a query string, which the runner refuses as unsafe - so the form was never
    submitted at all, the login never completed, and `/dashboard` was never discovered.
    """
    assert planner_payloads.submission_method("", ["username", "user_id", "password"]) == "POST"
    assert planner_payloads.submission_method("get", ["passwd"]) == "POST"
    # A search form is left exactly as the markup declares it.
    assert planner_payloads.submission_method("GET", ["q"]) == "GET"
    assert planner_payloads.submission_method("", ["q"]) == "GET"


def test_the_scheduled_step_carries_post_for_a_method_less_password_form():
    form = {**_PASSWORD_FORM, "method": "", "action": f"{_BASE}/password/test"}
    observations = [{"type": "form", "value": json.dumps(form), "confidence": 0.85}]
    methods = {
        str((item.get("params") or {}).get("method", ""))
        for item in _self_correct(observations)
        if item.get("tool") == "form_submit"
        and str((item.get("params") or {}).get("action", "")) == f"{_BASE}/password/test"
    }
    assert methods == {"POST"}, methods
