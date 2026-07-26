"""GraphQL introspection ingestion turns a schema into exercisable operation requests."""

from __future__ import annotations

import json

from sage.core.graphql_ingest import (
    ingest_graphql_text,
    looks_like_introspection,
    operation_requests,
    parse_introspection,
)


def _obj(name):
    return {"kind": "OBJECT", "name": name, "ofType": None}


def _scalar(name):
    return {"kind": "SCALAR", "name": name, "ofType": None}


def _nonnull(inner):
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def _list(inner):
    return {"kind": "LIST", "name": None, "ofType": inner}


_INTROSPECTION = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {"name": "me", "args": [], "type": _obj("User")},
                        {"name": "user", "args": [{"name": "id", "type": _nonnull(_scalar("ID"))}], "type": _obj("User")},
                        {"name": "count", "args": [], "type": _scalar("Int")},
                        {
                            "name": "search",
                            "args": [
                                {"name": "q", "type": _scalar("String")},
                                {"name": "filter", "type": _obj("FilterInput")},
                            ],
                            "type": _list(_obj("Result")),
                        },
                        {
                            "name": "report",
                            "args": [{"name": "spec", "type": _nonnull(_obj("ReportInput"))}],
                            "type": _obj("Report"),
                        },
                    ],
                },
                {
                    "name": "Mutation",
                    "kind": "OBJECT",
                    "fields": [
                        {"name": "deleteUser", "args": [{"name": "id", "type": _nonnull(_scalar("ID"))}], "type": _scalar("Boolean")}
                    ],
                },
            ],
        }
    }
}


def _ops():
    return {
        json.loads(o["value"])["field"]: json.loads(o["value"])
        for o in parse_introspection(_INTROSPECTION, "https://t/graphql")
        if o["type"] == "graphql_operation"
    }


def test_looks_like_introspection():
    assert looks_like_introspection(_INTROSPECTION)
    assert not looks_like_introspection({"data": {"user": {}}})
    assert not looks_like_introspection({"errors": []})


def test_object_return_gets_typename_selection_scalar_does_not():
    ops = _ops()
    assert ops["me"]["request"]["query"] == "query { me { __typename } }"
    assert ops["count"]["request"]["query"] == "query { count }"  # scalar: no selection set


def test_required_scalar_arg_becomes_a_variable_with_baseline():
    user = _ops()["user"]["request"]
    assert user["query"] == "query($id: ID!) { user(id: $id) { __typename } }"
    assert user["variables"] == {"id": "1"}


def test_optional_nonscalar_arg_is_omitted_but_scalar_kept():
    search = _ops()["search"]["request"]
    # q (String) kept; filter (input object) dropped because we cannot mint a baseline for it.
    assert search["variables"] == {"q": "1"}
    assert "filter" not in search["query"] and "$q: String" in search["query"]


def test_operation_with_required_nonscalar_arg_is_skipped():
    # `report(spec: ReportInput!)` cannot be built with a baseline -> no request emitted.
    assert "report" not in _ops()


def test_mutation_operations_are_included():
    ops = _ops()
    assert ops["deleteUser"]["op_type"] == "mutation"
    assert ops["deleteUser"]["request"]["query"] == "mutation($id: ID!) { deleteUser(id: $id) }"


def test_operation_requests_helper_and_ingest_text():
    obs = ingest_graphql_text(json.dumps(_INTROSPECTION), "https://t/graphql")
    reqs = operation_requests(obs)
    assert reqs and all(r["endpoint"] == "https://t/graphql" for r in reqs)
    assert all("query" in r["request"] for r in reqs)
    # a summary api_finding is emitted too
    assert any(o["type"] == "api_finding" and "graphql_schema" in o["value"] for o in obs)


def test_ingest_text_ignores_non_introspection():
    assert ingest_graphql_text('{"data":{"me":{"id":1}}}', "https://t/graphql") == []
    assert ingest_graphql_text("not json", "https://t/graphql") == []
