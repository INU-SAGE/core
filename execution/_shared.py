"""Helpers shared across execution/*_runner.py implementations.

Extracted because local_runner, container_runner, remote_runner, http_runner,
browser_runner, and burp_mcp_runner each hand-rolled identical copies.
"""
from __future__ import annotations

from html.parser import HTMLParser
from string import Formatter
from typing import Any


def render_args(args: list[str], context: dict) -> list[str]:
    rendered: list[str] = []
    formatter = Formatter()
    for arg in args:
        fields = [field_name for _, field_name, _, _ in formatter.parse(arg) if field_name]
        missing = [name for name in fields if name not in context]
        if missing:
            rendered.append(arg)
            continue
        rendered.append(arg.format(**context))
    return rendered


def network_target(step: dict) -> bool:
    target = str(step.get("target", "") or "")
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    return target.startswith(("http://", "https://")) or str(params.get("url", "")).startswith(("http://", "https://"))


def traffic_context(budget: Any, timeout: int) -> dict[str, Any]:
    return {
        "network_max_rps": max(1, int((budget.max_rps if budget else None) or 10)),
        "network_concurrency": max(1, int((budget.max_concurrency if budget else None) or 1)),
        "network_retries": max(0, int(budget.max_retries if budget else 0)),
        "network_retry_backoff_ms": max(
            0,
            int(((budget.retry_backoff_sec if budget else 0.5) or 0) * 1000),
        ),
        "network_retry_backoff_sec": max(
            0.0,
            float((budget.retry_backoff_sec if budget else 0.5) or 0),
        ),
        "network_timeout": max(1, min(int(timeout), 30)),
        "network_delay_sec": round(
            1.0 / max(1.0, float((budget.max_rps if budget else None) or 10)),
            3,
        ),
    }


def dedupe_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in observations:
        key = (str(item.get("type", "")), str(item.get("value", "")))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def normalize_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class ObservationHTMLParser(HTMLParser):
    """Shared by http_runner and browser_runner to collect links/scripts/forms/title."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.base_href = ""
        self._title_parts: list[str] = []
        self._in_title = False
        self._current_form: dict[str, Any] | None = None

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
            return
        if tag == "base" and attr_map.get("href") and not self.base_href:
            # Browsers resolve every relative URL against the first <base href>. Ignoring it
            # makes an SPA fallback page fetched at /missing/path invent descendants such as
            # /missing/path/assets/... forever, exhausting the scan before useful probes run.
            self.base_href = attr_map["href"]
            return
        if tag == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
            return
        if tag == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
            return
        if tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method", "get") or "get").upper(),
                "enctype": attr_map.get("enctype", ""),
                "fields": [],
                "file_fields": [],
            }
            return
        # `button` belongs here: a browser submits the clicked button's name and value with the
        # rest of the form, and a PHP handler guarding on `isset($_POST['submit'])` is one of
        # the most common shapes there is. Leaving it out meant the guard could never be
        # satisfied, so no probe reached the statement behind it - one lab's whole contact
        # handler redirects to its index page without it, which is what every probe measured
        # there: a 73KB landing page, identical for every payload.
        if tag in {"input", "textarea", "select", "button"} and self._current_form is not None:
            name = attr_map.get("name", "").strip()
            if name:
                self._current_form["fields"].append(name)
                if tag == "input" and attr_map.get("type", "").lower() == "file":
                    self._current_form["file_fields"].append(name)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
            return
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
