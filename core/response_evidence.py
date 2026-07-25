"""Canonical, value-minimizing HTTP response fingerprints and structural diffs."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Any


_VOLATILE_KEY = re.compile(
    r"^(?:timestamp|time|request[_-]?id|trace[_-]?id|correlation[_-]?id|nonce|csrf|etag|generated[_-]?at)$",
    re.IGNORECASE,
)
_SENSITIVE_PATH = re.compile(
    r"(?:email|phone|address|owner|account|balance|payment|card|ssn|dob|birth|order|vehicle|vin|license|private|secret)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CanonicalBody:
    kind: str
    sha256: str
    text: str
    volatile_paths: tuple[str, ...] = ()


def _normalize_json(value: Any, *, path: tuple[str, ...], volatile: list[str]) -> Any:
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key in sorted(value, key=lambda item: str(item)):
            key_text = str(key)
            child_path = (*path, key_text)
            if _VOLATILE_KEY.fullmatch(key_text):
                normalized[key_text] = "<SAGE_VOLATILE>"
                volatile.append(".".join(child_path))
            else:
                normalized[key_text] = _normalize_json(value[key], path=child_path, volatile=volatile)
        return normalized
    if isinstance(value, list):
        return [_normalize_json(item, path=(*path, str(index)), volatile=volatile) for index, item in enumerate(value)]
    return value


def canonical_body(body: str, content_type: str = "") -> CanonicalBody:
    text = str(body or "")
    stripped = text.strip()
    is_json = "json" in str(content_type or "").lower() or stripped.startswith(("{", "["))
    if is_json:
        try:
            parsed = json.loads(stripped)
            volatile: list[str] = []
            normalized = _normalize_json(parsed, path=(), volatile=volatile)
            rendered = json.dumps(normalized, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            return CanonicalBody("json", sha256(rendered.encode("utf-8")).hexdigest(), rendered, tuple(volatile))
        except (TypeError, ValueError):
            pass
    normalized_text = re.sub(r"\r\n?", "\n", text).strip()
    return CanonicalBody("text", sha256(normalized_text.encode("utf-8", errors="replace")).hexdigest(), normalized_text)


def _flatten_json(value: Any, path: tuple[str, ...] = ()) -> dict[str, Any]:
    flattened: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            flattened.update(_flatten_json(item, (*path, str(key))))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            flattened.update(_flatten_json(item, (*path, str(index))))
    else:
        flattened[".".join(path)] = value
    return flattened


def json_diff_summary(left_body: str, right_body: str, *, max_paths: int = 50) -> dict[str, Any]:
    try:
        left = _flatten_json(json.loads(left_body))
        right = _flatten_json(json.loads(right_body))
    except (TypeError, ValueError):
        return {"kind": "non_json", "changed_paths": []}
    changed: list[dict[str, str]] = []
    for path in sorted(set(left) | set(right)):
        if path not in left:
            change = "added"
        elif path not in right:
            change = "removed"
        elif left[path] != right[path]:
            change = "changed"
        else:
            continue
        changed.append({"path": path, "change": change})
        if len(changed) >= max(1, max_paths):
            break
    matching_sensitive = sorted(
        path for path in set(left) & set(right)
        if _SENSITIVE_PATH.search(path) and left[path] == right[path]
    )[:max_paths]
    return {
        "kind": "json",
        "changed_paths": changed,
        "matching_sensitive_paths": matching_sensitive,
        "left_paths": len(left),
        "right_paths": len(right),
    }
