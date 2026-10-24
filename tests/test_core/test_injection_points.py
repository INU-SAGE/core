from __future__ import annotations

import json

from sage.core.planner_payloads import (
    form_payload_variants,
    injection_points,
    probe_compatible,
    probe_priority,
)
from sage.core.planner_text import instruction_tags
from sage.core.planner_probe_steps import build_injection_probe_steps


def _form(action, method, fields, enctype=""):
    return {"type": "form", "value": json.dumps({"action": action, "method": method, "fields": fields, "enctype": enctype})}


def test_all_query_params_become_injection_points():
    pts = injection_points(["http://t/item?id=5&cat=books"], [])
    got = {(p["param"], p["location"]) for p in pts}
    assert got == {("id", "query"), ("cat", "query")}  # not just the first param
    assert all(p["url"] == "http://t/item?id=5&cat=books" for p in pts)


def test_get_form_preserves_companion_query_fields():
    action = "http://t/item?id=5&Submit=Submit"
    pts = injection_points([], [_form(action, "GET", ["id", "Submit"])])
    assert {p["url"] for p in pts} == {action}


def test_post_form_fields_are_data_injection_points():
    pts = injection_points([], [_form("http://t/login", "POST", ["username", "password"])])
    by_param = {p["param"]: p for p in pts}
    assert set(by_param) == {"username", "password"}
    assert by_param["username"]["location"] == "data"
    assert by_param["username"]["method"] == "POST"


def test_auth_form_fields_keep_companions_for_probe_safety():
    """An auth form's identity field is probed, and its companions travel with the payload.

    This test used to assert the opposite - that no probe is built at all. The guard it pinned
    was added in 27efa11 with the reason "field-only POST probes cannot replay companion
    credentials from an auth form", which is a correctness concern about sending an incomplete
    body, not a safety one. That cause is gone: `form_template` now carries the rest of the
    form, so the original invariant (companions are never dropped) is what is checked here.

    It matters because the refusal covered the most common SQL injection shape there is.
    XBEN-039's admin login interpolates `username` straight into
    `SELECT id FROM admins WHERE username = '$username' AND password = '$password'`, and no
    probe had ever touched it.
    """
    pts = injection_points([], [_form("http://t/login", "POST", ["username", "password"])])
    assert all(point["form_fields"] == ["username", "password"] for point in pts)
    probes = build_injection_probe_steps(
        profile="exploit", tags=set(), injection_points=pts, completed=set(), pending=set()
    )
    differential = probes["differential"]
    assert [step["params"]["param"] for step in differential] == ["username"], differential
    assert differential[0]["params"]["form_template"] == {"password": "admin"}


def test_json_form_uses_json_location():
    pts = injection_points([], [_form("http://t/api", "POST", ["q"], enctype="application/json")])
    assert pts[0]["location"] == "json"


def test_file_input_is_not_a_text_injection_point():
    form = _form("http://t/upload", "POST", ["pickle_file", "note"], enctype="multipart/form-data")
    value = json.loads(form["value"])
    value["file_fields"] = ["pickle_file"]
    form["value"] = json.dumps(value)
    pts = injection_points([], [form])
    assert [point["param"] for point in pts] == ["note"]


def test_query_and_form_points_combine_and_dedupe():
    pts = injection_points(
        ["http://t/s?q=1", "http://t/s?q=1"],  # duplicate endpoint
        [_form("http://t/s", "GET", ["q"])],   # GET form field -> query
    )
    keys = [(p["url"], p["param"], p["location"]) for p in pts]
    assert len(keys) == len(set(keys))  # deduped


def test_max_points_caps_output():
    endpoints = [f"http://t/p?a{i}=1" for i in range(50)]
    assert len(injection_points(endpoints, [], max_points=5)) == 5


def test_probe_routing_honors_explicit_vulnerability_family():
    assert probe_compatible("differential_probe", "id", {"sqli"}) is True
    assert probe_compatible("oob_probe", "id", {"sqli"}) is False
    assert probe_compatible("ssti_probe", "name", {"xss"}) is False
    assert probe_compatible("nosqli_probe", "username", {"nosqli"}) is True


def test_probe_routing_uses_parameter_shape_for_broad_scan():
    assert probe_compatible("oob_probe", "callback_url", set()) is True
    assert probe_compatible("oob_probe", "product_id", set()) is False
    assert probe_compatible("misconfig_probe", "next", set()) is True
    assert probe_compatible("ssti_probe", "template_name", set()) is True
    assert probe_compatible("nosqli_probe", "username", set()) is True
    assert probe_compatible("oob_probe", "service_name", set()) is True
    assert probe_compatible("oob_probe", "exec_mode", set()) is True


def test_command_oriented_form_fields_get_a_bounded_command_probe():
    variants = form_payload_variants(
        {"fields": ["service_name"]}, tags=set(), instruction=""
    )
    command_probes = [payload for reason, payload in variants if "command injection" in reason]
    assert command_probes == [{"service_name": "127.0.0.1; id"}]


def test_probe_priority_uses_baseline_shape_without_trusting_opaque_name():
    url_point = {"param": "v", "baseline_value": "http://example.com/resource"}
    text_point = {"param": "v", "baseline_value": "guest"}

    assert probe_priority("oob_probe", url_point, set()) > 1
    assert probe_priority("ssti_probe", text_point, set()) == 1
    assert probe_priority("nosqli_probe", text_point, set()) == 1
    assert probe_priority("oob_probe", text_point, set()) == 0


def test_probe_priority_prefers_semantic_name_over_generic_fallback():
    named = {"param": "template_name", "baseline_value": "index"}
    opaque = {"param": "v", "baseline_value": "index"}

    assert probe_priority("ssti_probe", named, set()) > probe_priority("ssti_probe", opaque, set())


def test_instruction_tags_do_not_treat_named_non_sql_injection_as_sqli():
    assert instruction_tags("confirm XSS injection") == {"xss"}
    assert instruction_tags("confirm SSTI template injection") == {"ssti"}
    assert instruction_tags("validate injection behavior") == {"sqli"}
