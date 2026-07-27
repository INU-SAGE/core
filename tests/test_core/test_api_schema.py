"""JSON API responses become request-body injection points."""

from __future__ import annotations

import json

from sage.core.api_schema import api_form_targets, extract_json_fields


def _target(body, url="http://x/api/Products", ct="application/json"):
    obs = extract_json_fields(body, url, ct)
    return obs, api_form_targets(obs)


def test_collection_records_become_a_post_body_form():
    body = json.dumps({"status": "success", "data": [
        {"id": 1, "name": "Apple", "description": "classic", "price": 1.99,
         "createdAt": "t", "updatedAt": "t", "deletedAt": None},
    ]})
    obs, targets = _target(body)
    assert targets
    t = targets[0]
    assert t["endpoint"] == "http://x/api/Products"
    assert set(t["fields"]) == {"name", "description", "price"}  # id/createdAt/... excluded
    assert t["sample"]["name"] == "Apple"


def test_top_level_record_and_query_stripped():
    body = json.dumps({"id": 5, "email": "a@b.c", "role": "customer"})
    obs, targets = _target(body, url="http://x/api/Users/5?foo=bar")
    assert targets[0]["endpoint"] == "http://x/api/Users/5"
    assert set(targets[0]["fields"]) == {"email", "role"}


def test_non_api_path_ignored():
    body = json.dumps({"data": [{"x": 1, "y": "z"}]})
    assert extract_json_fields(body, "http://x/home", "application/json") == []


def test_non_json_or_empty_ignored():
    assert extract_json_fields("<html>hi</html>", "http://x/api/Products", "text/html") == []
    assert extract_json_fields(json.dumps({"data": []}), "http://x/api/Products", "application/json") == []


def test_only_scalar_fields_are_injectable():
    body = json.dumps({"data": [{"id": 1, "name": "n", "tags": ["a"], "meta": {"k": "v"}, "active": True}]})
    _, targets = _target(body)
    # lists/dicts/bools are not scalar injection targets
    assert set(targets[0]["fields"]) == {"name"}
