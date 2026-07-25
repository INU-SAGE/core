"""Turn an OpenAPI 3.x / Swagger 2.0 spec into attack-surface observations.

A published API spec enumerates the whole documented surface — every operation, its query
parameters, and its request-body fields. Before this module SAGE only *tagged* a URL as
"api" when the string ``openapi``/``swagger`` appeared in it; it never parsed the spec, so
those documented endpoints and parameters were never turned into injection points and never
probed. This module converts a spec into the same ``endpoint`` and ``form`` observations the
crawler already emits, so the planner's ``injection_points`` expands over the entire API for
free. It is pure and deterministic: no network, no LLM.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

_METHODS = {"get", "post", "put", "patch", "delete"}
_PLACEHOLDER = "1"


def looks_like_spec(obj: Any) -> bool:
    """True if ``obj`` is an OpenAPI 3.x or Swagger 2.0 document with paths."""
    return (
        isinstance(obj, dict)
        and (str(obj.get("openapi", "")).startswith("3") or str(obj.get("swagger", "")).startswith("2"))
        and isinstance(obj.get("paths"), dict)
    )


def ingest_openapi_text(body: str, base_url: str) -> list[dict[str, Any]]:
    """Safe entry point: parse ``body`` as JSON and, if it is a spec, return observations.

    Returns ``[]`` for anything that is not a recognizable spec, never raises.
    """
    text = (body or "").lstrip()
    if not text.startswith("{"):
        return []
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not looks_like_spec(obj):
        return []
    try:
        return spec_observations(obj, base_url)
    except Exception:
        return []


def spec_observations(spec: dict[str, Any], base_url: str, *, max_ops: int = 200) -> list[dict[str, Any]]:
    """Convert a spec into ``endpoint`` + ``form`` observations for injection-point building."""
    api_base = _api_base(spec, base_url)
    observations: list[dict[str, Any]] = []
    seen: set[str] = set()
    ops = 0
    for path, item in (spec.get("paths") or {}).items():
        if ops >= max_ops or not isinstance(item, dict):
            continue
        shared = item.get("parameters", []) or []
        for method, op in item.items():
            if method.lower() not in _METHODS or not isinstance(op, dict):
                continue
            if ops >= max_ops:
                break
            ops += 1
            params = [_deref(p, spec) for p in (list(shared) + list(op.get("parameters", []) or [])) if isinstance(p, dict)]
            concrete_path = _substitute_path(str(path), params)
            url = f"{api_base}{concrete_path}"
            query = {
                str(p.get("name")): _PLACEHOLDER
                for p in params
                if p.get("in") == "query" and p.get("name")
            }
            endpoint_url = f"{url}?{urlencode(query)}" if query else url
            if endpoint_url not in seen:
                seen.add(endpoint_url)
                observations.append(
                    {"type": "endpoint", "value": endpoint_url, "confidence": 0.9, "source": "openapi"}
                )
            body_fields = _body_fields(op, params, spec)
            if method.lower() != "get" and body_fields:
                form = {
                    "action": url,
                    "method": method.upper(),
                    "enctype": "application/json" if _json_body(op, params, spec) else "application/x-www-form-urlencoded",
                    "fields": body_fields,
                }
                key = f"{method.upper()} {url} {','.join(body_fields)}"
                if key not in seen:
                    seen.add(key)
                    observations.append(
                        {"type": "form", "value": json.dumps(form), "confidence": 0.85, "source": "openapi"}
                    )
    return observations


# --- internals -------------------------------------------------------------------------

def _origin(base_url: str) -> str:
    parsed = urlparse(base_url or "")
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return (base_url or "").rstrip("/")


def _api_base(spec: dict[str, Any], base_url: str) -> str:
    if str(spec.get("openapi", "")).startswith("3"):
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict):
            server_url = str(servers[0].get("url", "") or "").strip()
            if server_url:
                # urljoin resolves both absolute server URLs and paths relative to the target.
                return urljoin(base_url if base_url.endswith("/") else base_url + "/", server_url).rstrip("/")
        return _origin(base_url)
    # Swagger 2.0
    host = str(spec.get("host", "") or "").strip()
    base_path = str(spec.get("basePath", "") or "").strip()
    schemes = spec.get("schemes") or []
    scheme = str(schemes[0]) if schemes else (urlparse(base_url).scheme or "https")
    if host:
        return f"{scheme}://{host}{base_path}".rstrip("/")
    return f"{_origin(base_url)}{base_path}".rstrip("/")


def _substitute_path(path: str, params: list[dict[str, Any]]) -> str:
    """Replace ``{name}`` path templates with a concrete placeholder so the URL is reachable."""
    out = path
    for param in params:
        if param.get("in") == "path" and param.get("name"):
            out = out.replace("{" + str(param["name"]) + "}", _PLACEHOLDER)
    # Any remaining templates (undocumented path params) still get a concrete value.
    while "{" in out and "}" in out and out.index("{") < out.index("}"):
        out = out[: out.index("{")] + _PLACEHOLDER + out[out.index("}") + 1 :]
    return out


def _deref(node: Any, spec: dict[str, Any], depth: int = 0) -> Any:
    """Resolve a local ``#/...`` ``$ref`` (best effort, bounded depth)."""
    if isinstance(node, dict) and "$ref" in node and depth < 10:
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            cur: Any = spec
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return node
            return _deref(cur, spec, depth + 1)
    return node


def _schema_field_names(schema: Any, spec: dict[str, Any]) -> list[str]:
    schema = _deref(schema, spec)
    if not isinstance(schema, dict):
        return []
    props = _deref(schema.get("properties", {}), spec)
    if isinstance(props, dict):
        return [str(name) for name in props if str(name).strip()]
    return []


def _json_body(op: dict[str, Any], params: list[dict[str, Any]], spec: dict[str, Any]) -> bool:
    request_body = _deref(op.get("requestBody", {}), spec)
    if isinstance(request_body, dict):
        content = request_body.get("content", {})
        if isinstance(content, dict) and any("json" in str(k).lower() for k in content):
            return True
    consumes = op.get("consumes") or []
    if any("json" in str(c).lower() for c in consumes):
        return True
    # Swagger body params imply a JSON body; formData params imply a form body.
    return any(p.get("in") == "body" for p in params)


def _body_fields(op: dict[str, Any], params: list[dict[str, Any]], spec: dict[str, Any]) -> list[str]:
    fields: list[str] = []
    # OpenAPI 3.x request body.
    request_body = _deref(op.get("requestBody", {}), spec)
    if isinstance(request_body, dict):
        content = request_body.get("content", {})
        if isinstance(content, dict):
            for media in content.values():
                if isinstance(media, dict):
                    fields.extend(_schema_field_names(media.get("schema", {}), spec))
    # Swagger 2.0 body / formData parameters.
    for param in params:
        if param.get("in") == "formData" and param.get("name"):
            fields.append(str(param["name"]))
        elif param.get("in") == "body":
            fields.extend(_schema_field_names(param.get("schema", {}), spec))
    # Dedupe, preserve order.
    out: list[str] = []
    seen: set[str] = set()
    for name in fields:
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return out
