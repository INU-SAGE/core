"""Derive request-body injection points from JSON API responses.

Once JS-route extraction finds ``/api/Products`` etc., a GET of that collection returns records
whose keys are exactly the fields a POST/PUT accepts. Those body fields are where API SQLi,
NoSQLi, and mass-assignment live, but SAGE only ever built injection points from query strings
and HTML forms. This module reads a JSON response, recovers one representative record, and emits
an ``api_form`` observation carrying the field list plus a valid sample body — the planner then
mutates each field through the differential oracle inside a full request (mirroring GraphQL
variable injection). Pure and deterministic.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

# Server-managed fields: keep them out of the injection set (and out of the create body).
_READONLY = {"id", "_id", "createdat", "updatedat", "deletedat", "__v"}


def _first_record(obj: Any) -> dict | None:
    if isinstance(obj, dict):
        data = obj.get("data", obj)
        if isinstance(data, list):
            return next((item for item in data if isinstance(item, dict)), None)
        if isinstance(data, dict):
            # a wrapper like {"data": {...}} or the record itself
            inner = data.get("data") if isinstance(data.get("data"), dict) else data
            return inner if isinstance(inner, dict) else None
    if isinstance(obj, list):
        return next((item for item in obj if isinstance(item, dict)), None)
    return None


def extract_json_fields(body: str, url: str, content_type: str = "") -> list[dict[str, Any]]:
    """Emit an ``api_form`` observation (POST body fields + sample) for a JSON API collection."""
    path = urlparse(url or "").path
    if "/api/" not in path and "/rest/" not in path:
        return []
    text = (body or "").lstrip()
    if "json" not in (content_type or "").lower() and text[:1] not in "{[":
        return []
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    record = _first_record(obj)
    if not isinstance(record, dict):
        return []

    sample: dict[str, Any] = {}
    for key, value in record.items():
        if str(key).lower() in _READONLY:
            continue
        # scalar, non-boolean fields are injectable and safe to echo back in a create body
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            sample[str(key)] = value
    if not sample:
        return []

    endpoint = (url or "").split("?")[0]
    payload = {"endpoint": endpoint, "method": "POST", "fields": list(sample), "sample": sample}
    return [{"type": "api_form", "value": json.dumps(payload, default=str), "confidence": 0.7, "source": "api_schema"}]


def api_form_targets(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract ``{endpoint, method, fields, sample}`` bundles from api_form observations."""
    out: list[dict[str, Any]] = []
    for obs in observations:
        if str(obs.get("type", "")) != "api_form":
            continue
        try:
            payload = json.loads(str(obs.get("value", "") or "{}"))
        except (ValueError, TypeError):
            continue
        if isinstance(payload, dict) and payload.get("endpoint") and isinstance(payload.get("sample"), dict):
            out.append(payload)
    return out
