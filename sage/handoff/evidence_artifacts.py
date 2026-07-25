"""Submission evidence formats that minimize target data while preserving replay proof."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sage.handoff.poc_exporter import redact_poc_data, redact_poc_text


_REQUEST_LINE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP/\S+)?$",
    re.IGNORECASE,
)
_SECRET_NAME = re.compile(
    r"(?:authorization|cookie|password|passwd|pwd|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|session(?:id)?|jwt|secret|credential|csrf)",
    re.IGNORECASE,
)


def _sanitized_url(value: str) -> tuple[str, list[dict[str, str]]]:
    parsed = urlparse(value)
    query: list[tuple[str, str]] = []
    har_query: list[dict[str, str]] = []
    for key, item in parse_qsl(parsed.query, keep_blank_values=True):
        safe = "[REDACTED]" if _SECRET_NAME.search(key) else redact_poc_text(item)
        query.append((key, safe))
        har_query.append({"name": key, "value": safe})
    return urlunparse(parsed._replace(query=urlencode(query))), har_query


def _sanitized_body(body: str, content_type: str) -> str:
    if not body:
        return ""
    if "json" in content_type.lower():
        try:
            return json.dumps(redact_poc_data(json.loads(body)), ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            return redact_poc_text(body)
    if "x-www-form-urlencoded" in content_type.lower():
        return urlencode(
            [
                (key, "[REDACTED]" if _SECRET_NAME.search(key) else redact_poc_text(item))
                for key, item in parse_qsl(body, keep_blank_values=True)
            ]
        )
    return redact_poc_text(body)


def _request_messages(value: str) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    lines = str(value or "").replace("\r\n", "\n").splitlines()
    index = 0
    while index < len(lines):
        match = _REQUEST_LINE.match(lines[index].strip())
        if not match:
            index += 1
            continue
        method = match.group(1).upper()
        url, query = _sanitized_url(match.group(2))
        headers: list[dict[str, str]] = []
        content_type = "application/octet-stream"
        index += 1
        while index < len(lines) and lines[index].strip():
            if ":" in lines[index]:
                key, item = lines[index].split(":", 1)
                key = key.strip()
                value = "[REDACTED]" if _SECRET_NAME.search(key) else redact_poc_text(item.strip())
                headers.append({"name": key, "value": value})
                if key.lower() == "content-type":
                    content_type = item.strip()
            index += 1
        if index < len(lines) and not lines[index].strip():
            index += 1
        body_lines: list[str] = []
        while index < len(lines) and not _REQUEST_LINE.match(lines[index].strip()):
            body_lines.append(lines[index])
            index += 1
        body = _sanitized_body("\n".join(body_lines).strip(), content_type)
        request: dict[str, Any] = {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": headers,
            "queryString": query,
            "headersSize": -1,
            "bodySize": len(body.encode("utf-8")) if body else 0,
        }
        if body:
            request["postData"] = {"mimeType": content_type, "text": body}
        messages.append(request)
    return messages


def _response(snapshot: dict[str, Any] | None) -> dict[str, Any]:
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    return {
        "status": int(snapshot.get("status", 0) or 0),
        "statusText": "",
        "httpVersion": "HTTP/1.1",
        "headers": [],
        "content": {
            "size": int(snapshot.get("length", 0) or 0),
            "mimeType": "application/octet-stream",
            "_sage_body_sha256": str(snapshot.get("body_sha256", "")),
            "_sage_canonical_sha256": str(snapshot.get("canonical_sha256", "")),
            "_sage_body_omitted": True,
        },
        "redirectURL": "",
        "headersSize": -1,
        "bodySize": int(snapshot.get("length", 0) or 0),
    }


def build_sanitized_har(
    *,
    baseline_request: str,
    test_request: str,
    poc_evidence: dict[str, Any],
) -> dict[str, Any]:
    baseline_messages = _request_messages(baseline_request)
    test_messages = _request_messages(test_request)
    entries: list[dict[str, Any]] = []

    def append(request: dict[str, Any], snapshot: dict[str, Any] | None, label: str) -> None:
        entries.append(
            {
                "startedDateTime": datetime.now(timezone.utc).isoformat(),
                "time": float((snapshot or {}).get("elapsed_ms", 0.0) or 0.0),
                "request": request,
                "response": _response(snapshot),
                "cache": {},
                "timings": {"send": -1, "wait": -1, "receive": -1},
                "_sage_label": label,
                "_sage_sanitized": True,
            }
        )

    if baseline_messages:
        append(baseline_messages[0], poc_evidence.get("baseline"), "baseline")
    selected = poc_evidence.get("selected_boolean_oracle")
    if isinstance(selected, dict) and len(test_messages) >= 2:
        true_snapshots = selected.get("true_responses", []) or []
        false_snapshots = selected.get("false_responses", []) or []
        for index, snapshot in enumerate(true_snapshots[:2]):
            append(test_messages[0], snapshot, f"true-{index + 1}")
        for index, snapshot in enumerate(false_snapshots[:2]):
            append(test_messages[1], snapshot, f"false-{index + 1}")
    elif isinstance(poc_evidence.get("boolean_oracle"), dict) and len(test_messages) >= 2:
        oracle = poc_evidence["boolean_oracle"]
        append(test_messages[0], (oracle.get("true") or {}).get("response"), "true")
        append(test_messages[1], (oracle.get("false") or {}).get("response"), "false")
    elif test_messages:
        tests = poc_evidence.get("tests", []) or []
        snapshot = (tests[0] or {}).get("response") if tests and isinstance(tests[0], dict) else None
        append(test_messages[0], snapshot, "test")
    return redact_poc_data(
        {
            "log": {
                "version": "1.2",
                "creator": {"name": "SAGE", "version": "0.0.0"},
                "comment": "Sanitized HAR: response bodies and credentials are intentionally omitted; hashes preserve proof identity.",
                "entries": entries,
            }
        }
    )


def dumps_sanitized_har(**kwargs: Any) -> str:
    return json.dumps(build_sanitized_har(**kwargs), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
