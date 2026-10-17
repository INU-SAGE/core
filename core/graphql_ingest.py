"""Turn a GraphQL introspection result into exercisable operation requests.

SAGE already sends a minimal ``{ __schema { queryType { name } } }`` probe, but nothing parses
the result, so the documented GraphQL surface is never exercised. This module parses a full
introspection response and, for every root Query/Mutation field, builds a concrete, valid
operation request (baseline scalar arguments passed as variables). The planner schedules those
requests so each operation is actually called and its response scored — the GraphQL analogue of
enumerating every REST operation from an OpenAPI spec.

It is pure and deterministic. Argument-level injection (mutating a variable as an injection
point) needs a GraphQL-aware injection point and is a separate follow-up; this establishes the
operation-level surface first.
"""

from __future__ import annotations

import json
import re
from typing import Any

# Bounded full introspection: types, fields, and their argument types (2 levels of type nesting
# is enough for NON_NULL/LIST wrappers around a named type).
INTROSPECTION_QUERY = (
    "query IntrospectionQuery { __schema { "
    "queryType { name } mutationType { name } "
    "types { name kind fields { name args { name type { kind name ofType "
    "{ kind name ofType { kind name } } } } type { kind name ofType { kind name } } } } "
    "} }"
)

_SCALAR_BASELINE = {"ID": "1", "String": "1", "Int": 1, "Float": 1.0, "Boolean": True}


def looks_like_introspection(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get("data"), dict)
        and isinstance(obj["data"].get("__schema"), dict)
    )


def ingest_graphql_text(body: str, endpoint_url: str) -> list[dict[str, Any]]:
    """Safe entry: parse ``body`` and, if it is an introspection result, return observations."""
    text = (body or "").lstrip()
    if not text.startswith("{"):
        return []
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not looks_like_introspection(obj):
        return []
    try:
        return parse_introspection(obj, endpoint_url)
    except Exception:
        return []


_MAX_INTROSPECTION_OPS = 100


def parse_introspection(result: dict[str, Any], endpoint_url: str) -> list[dict[str, Any]]:
    """Emit one ``graphql_operation`` observation per root Query/Mutation field."""
    schema = result["data"]["__schema"]
    types_by_name = {
        str(t.get("name")): t
        for t in schema.get("types", []) or []
        if isinstance(t, dict) and t.get("name")
    }
    observations: list[dict[str, Any]] = []
    ops = 0
    for op_type, root in (("query", schema.get("queryType")), ("mutation", schema.get("mutationType"))):
        root_name = root.get("name") if isinstance(root, dict) else None
        root_type = types_by_name.get(str(root_name)) if root_name else None
        if not root_type:
            continue
        for field in root_type.get("fields", []) or []:
            if ops >= _MAX_INTROSPECTION_OPS or not isinstance(field, dict) or not field.get("name"):
                continue
            request = _build_operation_request(op_type, field)
            if request is None:
                continue
            ops += 1
            observations.append(
                {
                    "type": "graphql_operation",
                    "value": json.dumps(
                        {
                            "endpoint": endpoint_url,
                            "op_type": op_type,
                            "field": str(field["name"]),
                            "request": request,
                        }
                    ),
                    "confidence": 0.85,
                    "source": "graphql",
                }
            )
    if observations:
        observations.append(
            {"type": "api_finding", "value": f"graphql_schema:{len(observations)}_operations", "confidence": 0.85}
        )
    return observations


# ``jobs(jobType: "${jobType}")`` - an interpolation sitting quoted in an argument position.
_TEMPLATE_ARG_RE = re.compile(
    r"(?P<arg>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*\"\$\{\s*(?P<var>[A-Za-z_$][A-Za-z0-9_$]*)\s*\}\""
)
_TEMPLATE_INTERPOLATION_RE = re.compile(r"\$\{")
_OP_HEADER_RE = re.compile(
    r"\A\s*(?P<op>query|mutation)\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)?\s*(?P<paren>\()?"
)
_MAX_TEMPLATE_ARGS = 3


def operation_from_template(endpoint_url: str, template: str) -> dict[str, Any] | None:
    """Turn a page's template-literal GraphQL query into an executable variables request.

    A query the page builds by interpolation - ``query { jobs(jobType: "${jobType}") { ... } }``
    - names its own injection point: the interpolation sits in an argument position and is
    quoted, so the argument is a string. Rewriting it to
    ``query($jobType: String!) { jobs(jobType: $jobType) { ... } }`` hands the deterministic
    oracle a variable to mutate while the operation stays intact, which is exactly the shape
    ``graphql_operation`` consumers already take.

    Returns ``None`` unless the rewrite is unambiguous: the document must carry a plain
    ``query``/``mutation`` header with no variable block of its own, and every interpolation in
    it must be one of the quoted argument positions - a leftover ``${...}`` would be sent as
    literal text and make the query invalid.
    """
    text = str(template or "")
    if not text.strip() or not str(endpoint_url or "").strip():
        return None
    header = _OP_HEADER_RE.match(text)
    if not header or header.group("paren"):
        return None
    matches = list(_TEMPLATE_ARG_RE.finditer(text))
    if not matches or len(matches) > _MAX_TEMPLATE_ARGS:
        return None
    if len(matches) != len(_TEMPLATE_INTERPOLATION_RE.findall(text)):
        return None  # an interpolation this rewrite does not cover would corrupt the query

    names: list[str] = []
    for match in matches:
        name = match.group("var")
        if name not in names:
            names.append(name)
    rewritten = _TEMPLATE_ARG_RE.sub(lambda m: f"{m.group('arg')}: ${m.group('var')}", text)
    decls = ", ".join(f"${name}: String!" for name in names)
    insert_at = header.end("name") if header.group("name") else header.end("op")
    rewritten = f"{rewritten[:insert_at]}({decls}){rewritten[insert_at:]}"
    return {
        "endpoint": str(endpoint_url),
        "op_type": header.group("op"),
        "field": str(matches[0].group("arg")),
        "request": {
            "query": " ".join(rewritten.split()),
            "variables": {name: _SCALAR_BASELINE["String"] for name in names},
        },
    }


def operation_requests(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract ``{endpoint, request}`` pairs from graphql_operation observations."""
    out: list[dict[str, Any]] = []
    for obs in observations:
        if str(obs.get("type", "")) != "graphql_operation":
            continue
        try:
            payload = json.loads(str(obs.get("value", "") or "{}"))
        except (ValueError, TypeError):
            continue
        if isinstance(payload, dict) and payload.get("endpoint") and isinstance(payload.get("request"), dict):
            out.append({"endpoint": str(payload["endpoint"]), "request": payload["request"]})
    return out


# --- internals -------------------------------------------------------------------------

def _unwrap(type_node: Any) -> tuple[str, str]:
    """Return the (base_kind, base_name) of a possibly NON_NULL/LIST-wrapped type."""
    node = type_node
    for _ in range(10):
        if not isinstance(node, dict):
            return "", ""
        kind = str(node.get("kind", ""))
        if kind in ("NON_NULL", "LIST") and node.get("ofType"):
            node = node["ofType"]
            continue
        return kind, str(node.get("name", "") or "")
    return "", ""


def _type_ref_str(type_node: Any) -> str:
    """Rebuild a GraphQL type string (``ID!``, ``[String]``) for a variable declaration."""
    if not isinstance(type_node, dict):
        return ""
    kind = str(type_node.get("kind", ""))
    if kind == "NON_NULL":
        return _type_ref_str(type_node.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + _type_ref_str(type_node.get("ofType")) + "]"
    return str(type_node.get("name", "") or "")


def _baseline_for(type_node: Any) -> tuple[bool, Any]:
    """(supported, value) baseline for a scalar argument; unsupported for non-scalar inputs."""
    kind, name = _unwrap(type_node)
    if kind in ("SCALAR", "ENUM") or name in _SCALAR_BASELINE:
        return True, _SCALAR_BASELINE.get(name, "1")
    return False, None


def _build_operation_request(op_type: str, field: dict[str, Any]) -> dict[str, Any] | None:
    """Build a valid ``{query, variables}`` request calling ``field`` with baseline args.

    Skips the operation if a *required* argument cannot be given a scalar baseline, so every
    generated request is a valid, executable query.
    """
    name = str(field["name"])
    var_decls: list[str] = []
    call_args: list[str] = []
    variables: dict[str, Any] = {}
    for arg in field.get("args", []) or []:
        if not isinstance(arg, dict) or not arg.get("name"):
            continue
        arg_name = str(arg["name"])
        type_ref = _type_ref_str(arg.get("type"))
        supported, value = _baseline_for(arg.get("type"))
        required = type_ref.endswith("!")
        if not supported:
            if required:
                return None  # cannot build a valid call without this argument
            continue
        var_decls.append(f"${arg_name}: {type_ref}")
        call_args.append(f"{arg_name}: ${arg_name}")
        variables[arg_name] = value

    # Scalar/enum return types take no selection set; everything else needs one (__typename is
    # universally valid on object/interface/union types).
    ret_kind, _ = _unwrap(field.get("type"))
    selection = "" if ret_kind in ("SCALAR", "ENUM") else " { __typename }"
    header = f"({', '.join(var_decls)})" if var_decls else ""
    call = f"{name}({', '.join(call_args)})" if call_args else name
    query = f"{op_type}{header} {{ {call}{selection} }}"
    return {"query": query, "variables": variables}
