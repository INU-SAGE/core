from __future__ import annotations

import json

import pytest

from sage.http_input import load_imported_request, parse_curl, parse_har, parse_raw_http


def test_raw_json_request_preserves_runtime_secrets_but_hides_values_from_metadata():
    imported = parse_raw_http(
        "POST /api/orders?view=full HTTP/1.1\r\n"
        "Host: example.test\r\n"
        "Authorization: Bearer super-secret\r\n"
        "Content-Type: application/json\r\n\r\n"
        '{"order":{"id":17,"note":"hello"},"password":"do-not-probe"}'
    )
    runtime = imported.runtime_template()
    metadata = imported.safe_metadata()

    assert imported.url == "http://example.test/api/orders?view=full"
    assert runtime["headers"]["Authorization"] == "Bearer super-secret"
    assert runtime["body"]["password"] == "do-not-probe"
    assert "super-secret" not in json.dumps(metadata)
    assert "do-not-probe" not in json.dumps(metadata)
    assert {(point["location"], point["name"]) for point in metadata["injection_points"]} == {
        ("query", "view"),
        ("json", "id"),
        ("json", "note"),
    }


def test_curl_form_and_cookie_are_parsed():
    imported = parse_curl(
        "curl -X POST -H 'X-Query: inventory' -b 'sid=secret' "
        "--data 'item=apple&quantity=2' https://example.test/cart"
    )
    assert imported.method == "POST"
    assert imported.body_kind == "form"
    assert imported.headers["Cookie"] == "sid=secret"
    assert {(point["location"], point["name"]) for point in imported.injection_points()} == {
        ("data", "item"),
        ("data", "quantity"),
        ("header", "X-Query"),
    }


def test_har_entry_selection_and_graphql_variable_points():
    har = {
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": "https://example.test/health", "headers": []}},
                {
                    "request": {
                        "method": "POST",
                        "url": "https://example.test/graphql",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"query": "query($id: ID!){order(id:$id){id}}", "variables": {"id": "42"}}),
                        },
                    }
                },
            ]
        }
    }
    imported = parse_har(json.dumps(har), entry_index=1)
    paths = [point["path"] for point in imported.injection_points()]
    assert ["variables", "id"] in paths
    assert ["query"] in paths


def test_numeric_resource_path_becomes_injection_point():
    imported = parse_raw_http("GET /api/orders/123 HTTP/1.1\nHost: example.test\n\n")
    assert {point["location"] for point in imported.injection_points()} == {"path"}


def test_loader_requires_csrf_source_url(tmp_path):
    request = tmp_path / "request.txt"
    request.write_text("GET / HTTP/1.1\nHost: example.test\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="CSRF refresh"):
        load_imported_request(request, csrf_field="csrf")
