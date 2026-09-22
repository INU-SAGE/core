"""Memory-only same-origin browser request capture.

Full replay templates live only on the HTTP runner. Persistable observations contain opaque
template ids plus URL/method/field names, never cookies, authorization values, passwords,
tokens, or request field values.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sage.core.authz_policy import authz_target_eligible, is_auth_flow, is_public_resource


_SENSITIVE_FIELD = re.compile(
    r"(?:^sid$|pass(?:word)?|passwd|secret|token|authorization|cookie|csrf|session|api[_-]?key|otp|mfa)",
    re.IGNORECASE,
)
_IDENTIFIER_FIELD = re.compile(r"(?:^id$|id$|_id$|uuid$|basket|cart|order|user|account)", re.IGNORECASE)
_ACTIVE_SAFE_PATH = re.compile(r"(?:search|query|filter|lookup|preview|validate|calculate)", re.IGNORECASE)
_BROWSER_TRANSPORT_PATH = re.compile(r"/(?:socket\.io|sockjs)(?:/|$)", re.IGNORECASE)
_MAX_VALUE_LENGTH = 512


def _bounded_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:_MAX_VALUE_LENGTH]
    return str(value)[:_MAX_VALUE_LENGTH]


def _json_fields(
    value: Any,
    *,
    path: list[Any] | None = None,
) -> tuple[Any, list[dict[str, Any]], list[tuple[str, str]]]:
    current_path = list(path or [])
    points: list[dict[str, Any]] = []
    identifiers: list[tuple[str, str]] = []
    if isinstance(value, dict):
        captured: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            item_path = [*current_path, key]
            if _SENSITIVE_FIELD.search(key):
                captured[key] = "__SAGE_REDACTED__"
                continue
            nested, nested_points, nested_ids = _json_fields(item, path=item_path)
            captured[key] = nested
            points.extend(nested_points)
            identifiers.extend(nested_ids)
        return captured, points, identifiers
    if isinstance(value, list):
        captured_items = []
        for index, item in enumerate(value[:50]):
            nested, nested_points, nested_ids = _json_fields(item, path=[*current_path, index])
            captured_items.append(nested)
            points.extend(nested_points)
            identifiers.extend(nested_ids)
        return captured_items, points, identifiers
    if current_path:
        name = str(current_path[-1])
        points.append({"name": name, "location": "json", "path": current_path})
        if _IDENTIFIER_FIELD.search(name) and value not in {None, ""}:
            identifiers.append((name, str(value)))
    return _bounded_value(value), points, identifiers


def _safe_url(url: str) -> str:
    parsed = urlparse(url)
    query_names = [key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    safe_query = urlencode([(key, "") for key in query_names])
    segments = parsed.path.split("/")
    safe_segments = [
        "{id}"
        if segment.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{16,}", segment)
        else segment
        for segment in segments
    ]
    return urlunparse(
        parsed._replace(path="/".join(safe_segments), query=safe_query, fragment="")
    )


class BrowserTrafficRecorder:
    def __init__(self, target_origin: str, *, max_templates: int = 80) -> None:
        parsed = urlparse(target_origin)
        self.target_origin = f"{parsed.scheme}://{parsed.netloc}"
        self.max_templates = max(1, int(max_templates))
        self._templates: dict[str, dict[str, Any]] = {}
        self._metadata: dict[str, dict[str, Any]] = {}
        self._request_templates: dict[object, str] = {}
        self._identifier_sources: dict[str, tuple[str, str]] = {}
        self._dependencies: list[dict[str, str]] = []
        self._sequence = 0
        self._lock = threading.Lock()
        self.capture_safe_writes = False

    @staticmethod
    def _request_key(request: Any) -> object:
        implementation = getattr(request, "_impl_obj", None)
        guid = getattr(implementation, "_guid", None) or getattr(request, "_guid", None)
        return str(guid) if guid else id(request)

    def _same_origin(self, url: str) -> bool:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}" == self.target_origin

    @staticmethod
    def _headers(request: Any) -> dict[str, str]:
        raw = getattr(request, "headers", {}) or {}
        if callable(raw):
            try:
                raw = raw()
            except Exception:
                raw = {}
        return {str(key).lower(): str(value) for key, value in raw.items()} if isinstance(raw, dict) else {}

    def record_request(self, request: Any) -> None:
        url = str(getattr(request, "url", "") or "")
        method = str(getattr(request, "method", "GET") or "GET").upper()
        resource_type = str(getattr(request, "resource_type", "") or "")
        if not self._same_origin(url) or resource_type not in {"xhr", "fetch", "document"}:
            return
        with self._lock:
            if len(self._templates) >= self.max_templates:
                return
            headers = self._headers(request)
            parsed = urlparse(url)
            points: list[dict[str, Any]] = []
            identifiers: list[tuple[str, str]] = []
            has_sensitive_query = False
            for key, value in parse_qsl(parsed.query, keep_blank_values=True):
                if _SENSITIVE_FIELD.search(key):
                    has_sensitive_query = True
                    continue
                points.append({"name": key, "location": "query", "path": [key]})
                if _IDENTIFIER_FIELD.search(key) and value:
                    identifiers.append((key, value))
            populated_segments = [segment for segment in parsed.path.split("/") if segment]
            for index, segment in enumerate(populated_segments):
                if segment.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{16,}", segment):
                    points.append({"name": "id", "location": "path", "path": [index]})
                    identifiers.append(("path_id", segment))

            body_kind = "none"
            body: Any = None
            content_type = headers.get("content-type", "")
            post_data = getattr(request, "post_data", None)
            if callable(post_data):
                try:
                    post_data = post_data()
                except Exception:
                    post_data = None
            if isinstance(post_data, str) and post_data:
                if "json" in content_type:
                    try:
                        parsed_body = json.loads(post_data)
                    except (TypeError, ValueError):
                        parsed_body = None
                    if parsed_body is not None:
                        body_kind = "json"
                        body, body_points, body_ids = _json_fields(parsed_body)
                        points.extend(body_points)
                        identifiers.extend(body_ids)
                    else:
                        body_kind = "raw"
                elif "application/x-www-form-urlencoded" in content_type:
                    body_kind = "form"
                    body = []
                    for key, value in parse_qsl(post_data, keep_blank_values=True):
                        if _SENSITIVE_FIELD.search(key):
                            body.append((key, "__SAGE_REDACTED__"))
                            continue
                        body.append((key, _bounded_value(value)))
                        points.append({"name": key, "location": "data", "path": [key]})
                        if _IDENTIFIER_FIELD.search(key) and value:
                            identifiers.append((key, value))
                else:
                    body_kind = "raw"

            signature_payload = {
                "method": method,
                "url": _safe_url(url),
                "fields": [(point["location"], point["path"]) for point in points],
            }
            digest = hashlib.sha256(
                json.dumps(signature_payload, sort_keys=True, ensure_ascii=True).encode("utf-8")
            ).hexdigest()[:16]
            template_id = f"browser-{digest}"
            auth_flow = is_auth_flow(url)
            transport_flow = bool(_BROWSER_TRANSPORT_PATH.search(parsed.path))
            redacted = has_sensitive_query or "__SAGE_REDACTED__" in json.dumps(body, ensure_ascii=True)
            replayable = bool(
                method in {"GET", "HEAD"}
                and not auth_flow
                and not transport_flow
                and not redacted
                and not is_public_resource(url)
            )
            active_safe = bool(
                replayable
                or (
                    method in {"POST", "PUT", "PATCH"}
                    and (_ACTIVE_SAFE_PATH.search(parsed.path) or (self.capture_safe_writes and points))
                    and not auth_flow
                    and not transport_flow
                    and not redacted
                )
            )
            has_identifier = bool(identifiers or any(point["location"] == "path" for point in points))
            expected_private = bool(
                not transport_flow
                and authz_target_eligible(
                    url,
                    method=method,
                    has_identifier=has_identifier,
                )
            )
            self._sequence += 1
            template = {
                "template_id": template_id,
                "method": method,
                "url": url,
                "display_url": _safe_url(url),
                "headers": ({"Content-Type": content_type} if content_type else {}),
                "body_kind": body_kind,
                "body": body,
                "injection_points": points,
                "source": "browser",
                "resource_type": resource_type,
                "replayable": replayable,
                "active_safe": active_safe,
                "expected_private": expected_private,
                "sequence": self._sequence,
            }
            self._templates.setdefault(template_id, template)
            self._request_templates[self._request_key(request)] = template_id

            dependency_ids: list[str] = []
            for field_name, value in identifiers:
                source = self._identifier_sources.get(value)
                if source and source[0] != template_id:
                    dependency = {
                        "parent_template_id": source[0],
                        "child_template_id": template_id,
                        "source_field": source[1],
                        "target_field": field_name,
                    }
                    if dependency not in self._dependencies:
                        self._dependencies.append(dependency)
                    dependency_ids.append(source[0])
                self._identifier_sources[value] = (template_id, field_name)

            self._metadata[template_id] = {
                "template_id": template_id,
                "method": method,
                "url": _safe_url(url),
                "resource_type": resource_type,
                "query_fields": [point["name"] for point in points if point["location"] == "query"],
                "body_fields": [point["name"] for point in points if point["location"] in {"json", "data"}],
                "id_fields": [point["name"] for point in points if point["location"] == "path" or _IDENTIFIER_FIELD.search(point["name"])],
                "injection_points": points,
                "replayable": replayable,
                "active_safe": active_safe,
                "expected_private": expected_private,
                "depends_on": sorted(set(dependency_ids)),
                "sequence": self._sequence,
            }

    def record_response(self, response: Any) -> None:
        request = getattr(response, "request", None)
        if request is None:
            return
        with self._lock:
            template_id = self._request_templates.get(self._request_key(request))
        if not template_id:
            return
        headers = getattr(response, "headers", {}) or {}
        content_type = str(headers.get("content-type", "")) if isinstance(headers, dict) else ""
        if "json" not in content_type.lower():
            return
        try:
            payload = response.json()
        except Exception:
            return

        identifiers: list[tuple[str, str]] = []

        def walk(value: Any, key: str = "") -> None:
            if isinstance(value, dict):
                for child_key, child in value.items():
                    walk(child, str(child_key))
            elif isinstance(value, list):
                for child in value[:100]:
                    walk(child, key)
            elif key and _IDENTIFIER_FIELD.search(key) and value not in {None, ""}:
                identifiers.append((key, str(value)))

        walk(payload)
        with self._lock:
            for field_name, value in identifiers:
                self._identifier_sources[value] = (template_id, field_name)

    def templates(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(template) for template in self._templates.values()]

    def observations(self) -> list[dict[str, Any]]:
        with self._lock:
            observations = [
                {
                    "type": "browser_request_template",
                    "value": json.dumps(metadata, sort_keys=True, ensure_ascii=True),
                    "confidence": 0.9,
                }
                for metadata in self._metadata.values()
            ]
            observations.extend(
                {
                    "type": "object_dependency",
                    "value": json.dumps(dependency, sort_keys=True, ensure_ascii=True),
                    "confidence": 0.82,
                }
                for dependency in self._dependencies
            )
            return observations


def install_templates(
    templates: list[dict[str, Any]],
    sink: Callable[[dict[str, Any]], str] | None,
) -> list[str]:
    if sink is None:
        return []
    installed: list[str] = []
    for template in templates:
        try:
            installed.append(str(sink(template)))
        except (TypeError, ValueError):
            continue
    return installed
