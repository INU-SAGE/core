"""OpenAPI/Swagger ingestion turns a documented API surface into injection points."""

from __future__ import annotations

import json

from sage.core.openapi_ingest import ingest_openapi_text, looks_like_spec, spec_observations
from sage.core.planner_payloads import injection_points
from sage.core.planner_text import extract_endpoints

_OPENAPI_30 = {
    "openapi": "3.0.1",
    "servers": [{"url": "/api/v3"}],
    "paths": {
        "/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True},
                    {"name": "expand", "in": "query"},
                ]
            }
        },
        "/orders": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/Order"}}
                    }
                }
            }
        },
    },
    "components": {
        "schemas": {
            "Order": {"type": "object", "properties": {"sku": {"type": "string"}, "qty": {"type": "integer"}}}
        }
    },
}

_SWAGGER_20 = {
    "swagger": "2.0",
    "host": "api.example.com",
    "basePath": "/v1",
    "schemes": ["https"],
    "paths": {
        "/search": {
            "get": {"parameters": [{"name": "q", "in": "query"}, {"name": "lang", "in": "query"}]}
        },
        "/login": {
            "post": {
                "consumes": ["application/x-www-form-urlencoded"],
                "parameters": [
                    {"name": "user", "in": "formData"},
                    {"name": "pass", "in": "formData"},
                ],
            }
        },
    },
}


def test_looks_like_spec_discriminates():
    assert looks_like_spec(_OPENAPI_30)
    assert looks_like_spec(_SWAGGER_20)
    assert not looks_like_spec({"just": "json"})
    assert not looks_like_spec({"openapi": "3.0", "paths": "notadict"})


def test_openapi3_query_and_path_params_become_endpoints():
    obs = spec_observations(_OPENAPI_30, "https://target.example")
    endpoints = extract_endpoints(obs)
    # server url is relative -> resolved against the target origin; path param concretized.
    assert "https://target.example/api/v3/users/1?expand=1" in endpoints


def test_openapi3_json_request_body_becomes_a_form():
    obs = spec_observations(_OPENAPI_30, "https://target.example")
    forms = [json.loads(o["value"]) for o in obs if o["type"] == "form"]
    order = next(f for f in forms if f["action"].endswith("/orders"))
    assert order["method"] == "POST"
    assert "json" in order["enctype"]
    assert set(order["fields"]) == {"sku", "qty"}


def test_spec_params_flow_all_the_way_into_injection_points():
    # The real payoff: documented query + body params must surface as probe injection points.
    obs = spec_observations(_OPENAPI_30, "https://target.example")
    points = injection_points(extract_endpoints(obs), obs, max_points=50)
    params = {(p["param"], p["location"]) for p in points}
    assert ("expand", "query") in params
    assert ("sku", "json") in params and ("qty", "json") in params


def test_swagger2_host_basepath_and_formdata():
    obs = spec_observations(_SWAGGER_20, "http://ignored.example")
    endpoints = extract_endpoints(obs)
    assert "https://api.example.com/v1/search?q=1&lang=1" in endpoints
    points = injection_points(endpoints, obs, max_points=50)
    params = {(p["param"], p["location"]) for p in points}
    assert ("q", "query") in params
    assert ("user", "data") in params and ("pass", "data") in params


def test_ingest_text_ignores_non_spec_json_and_garbage():
    assert ingest_openapi_text('{"hello": "world"}', "https://t.example") == []
    assert ingest_openapi_text("not json at all", "https://t.example") == []
    assert ingest_openapi_text("", "https://t.example") == []


def test_ingest_text_parses_a_real_spec_body():
    obs = ingest_openapi_text(json.dumps(_SWAGGER_20), "https://api.example.com")
    assert any(o["type"] == "endpoint" and "/v1/search" in o["value"] for o in obs)
    assert all(o.get("source") == "openapi" for o in obs)
