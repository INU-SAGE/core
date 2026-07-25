"""Bounded structured browser-action DSL.

The DSL deliberately exposes ordinary user interactions only. It has no JavaScript/evaluate,
file upload, arbitrary navigation, or shell escape, so planner/LLM suggestions remain a
reviewable sequence of fill/click/press/wait operations.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

_ALLOWED = {"fill", "click", "press", "select", "check", "wait_for", "wait", "navigate", "reload"}
_KEY = re.compile(r"^[A-Za-z0-9+_-]{1,32}$")


def normalize_browser_actions(raw_actions: Any, *, max_actions: int = 12) -> list[dict[str, Any]]:
    if not isinstance(raw_actions, list):
        return []
    normalized: list[dict[str, Any]] = []
    for raw in raw_actions[:max_actions]:
        if not isinstance(raw, dict):
            continue
        action = str(raw.get("action", "") or "").strip().lower()
        if action not in _ALLOWED:
            continue
        if action == "wait":
            try:
                milliseconds = max(0, min(int(raw.get("ms", 0) or 0), 2000))
            except (TypeError, ValueError):
                continue
            normalized.append({"action": "wait", "ms": milliseconds})
            continue
        if action == "reload":
            normalized.append({"action": "reload"})
            continue
        if action == "navigate":
            value = str(raw.get("value", "") or "").strip()
            parsed = urlparse(value)
            if (
                not value
                or len(value) > 2048
                or "\x00" in value
                or "\n" in value
                or (parsed.scheme and parsed.scheme not in {"http", "https"})
            ):
                continue
            normalized.append({"action": "navigate", "value": value})
            continue
        selector = str(raw.get("selector", "") or "").strip()
        if not selector or len(selector) > 512 or "\x00" in selector or "\n" in selector:
            continue
        item: dict[str, Any] = {"action": action, "selector": selector}
        if action in {"fill", "select"}:
            value = str(raw.get("value", "") or "")
            if len(value) > 4096:
                continue
            item["value"] = value
        elif action == "press":
            key = str(raw.get("key", "Enter") or "Enter")
            if not _KEY.fullmatch(key):
                continue
            item["key"] = key
        normalized.append(item)
    return normalized


def _substitute(value: str, variables: dict[str, str]) -> str:
    rendered = value
    for key, replacement in variables.items():
        rendered = rendered.replace("{{" + key + "}}", replacement)
    return rendered


def execute_browser_actions(
    page: Any,
    actions: Any,
    *,
    variables: dict[str, str] | None = None,
    timeout_ms: int = 5000,
) -> list[str]:
    """Execute validated actions and return a compact, value-free trace."""
    normalized = normalize_browser_actions(actions)
    variables = dict(variables or {})
    trace: list[str] = []
    for index, item in enumerate(normalized):
        action = item["action"]
        if action == "wait":
            page.wait_for_timeout(item["ms"])
            trace.append(f"{index}:wait({item['ms']}ms)")
            continue
        if action == "reload":
            page.reload(wait_until="load", timeout=timeout_ms)
            trace.append(f"{index}:reload")
            continue
        if action == "navigate":
            page.goto(urljoin(str(getattr(page, "url", "") or ""), item["value"]), wait_until="load", timeout=timeout_ms)
            trace.append(f"{index}:navigate")
            continue
        selector = item["selector"]
        locator = page.locator(selector).first
        if action == "fill":
            locator.fill(_substitute(item["value"], variables), timeout=timeout_ms)
        elif action == "click":
            locator.click(timeout=timeout_ms)
        elif action == "press":
            locator.press(item["key"], timeout=timeout_ms)
        elif action == "select":
            locator.select_option(_substitute(item["value"], variables), timeout=timeout_ms)
        elif action == "check":
            locator.check(timeout=timeout_ms)
        elif action == "wait_for":
            locator.wait_for(state="visible", timeout=timeout_ms)
        trace.append(f"{index}:{action}({selector[:80]})")
    return trace
