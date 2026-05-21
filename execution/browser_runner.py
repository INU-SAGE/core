from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import json
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse


class _BrowserHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._title_parts: list[str] = []
        self._in_title = False
        self._current_form: dict[str, Any] | None = None

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {key.lower(): value or "" for key, value in attrs}
        if tag == "title":
            self._in_title = True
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
                "fields": [],
            }
            return
        if tag in {"input", "textarea", "select"} and self._current_form is not None:
            name = attr_map.get("name", "").strip()
            if name:
                self._current_form["fields"].append(name)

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


@dataclass
class BrowserRunner:
    @staticmethod
    def _sync_playwright():
        from playwright.sync_api import sync_playwright

        return sync_playwright

    @staticmethod
    def _build_url(target: str, request_cfg: dict[str, Any]) -> str:
        if request_cfg.get("url"):
            return str(request_cfg["url"])
        path = str(request_cfg.get("path", "") or "")
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return urljoin(target.rstrip("/") + "/", path.lstrip("/"))

    @staticmethod
    def _normalize_mapping(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def run(self, step: dict, tool: dict) -> dict:
        request_cfg = step.get("params", {}) or {}
        target = str(step.get("target", ""))
        url = self._build_url(target, request_cfg)
        timeout = int(step.get("timeout_sec", 60))
        fill = self._normalize_mapping(request_cfg.get("fill"))
        click_selector = str(request_cfg.get("click", "") or "").strip()
        wait_until = str(request_cfg.get("wait_until", "networkidle") or "networkidle")

        try:
            with self._sync_playwright()() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(url, wait_until=wait_until, timeout=timeout * 1000)
                for selector, value in fill.items():
                    page.fill(str(selector), str(value))
                if click_selector:
                    page.click(click_selector)
                    page.wait_for_load_state(wait_until, timeout=timeout * 1000)
                html = page.content()
                final_url = page.url
                title = page.title()
                browser.close()
        except Exception as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": str(exc),
                "exit_code": 1,
                "runner": "builtin_browser",
            }

        parser = _BrowserHTMLParser()
        try:
            parser.feed(html)
        except Exception:
            pass

        observations: list[dict[str, Any]] = [
            {"type": "endpoint", "value": final_url, "confidence": 0.95},
            {"type": "service", "value": "browser_rendered", "confidence": 0.8},
        ]
        if title:
            observations.append({"type": "service", "value": f"title:{title}", "confidence": 0.75})
        for key, _ in parse_qsl(urlparse(final_url).query, keep_blank_values=True):
            observations.append({"type": "parameter", "value": key, "confidence": 0.8})
        for link in parser.links[:50]:
            observations.append({"type": "endpoint", "value": urljoin(final_url, link), "confidence": 0.75})
        for script_src in parser.scripts[:20]:
            observations.append({"type": "endpoint", "value": urljoin(final_url, script_src), "confidence": 0.65})
        for form in parser.forms[:20]:
            action = urljoin(final_url, str(form.get("action", "") or ""))
            method = str(form.get("method", "GET")).upper()
            fields = [field for field in form.get("fields", []) if isinstance(field, str)]
            stored_form = {
                "action": action,
                "method": method,
                "fields": fields,
                "source_url": final_url,
            }
            observations.append(
                {
                    "type": "form",
                    "value": json.dumps(stored_form, ensure_ascii=True),
                    "confidence": 0.85,
                }
            )
            for field in fields:
                observations.append({"type": "parameter", "value": field, "confidence": 0.8})
        body_lower = html.lower()
        if "graphql" in body_lower or "__schema" in body_lower:
            observations.append({"type": "api_finding", "value": "graphql_response_hint", "confidence": 0.76})
        for value in fill.values():
            string_value = str(value)
            if string_value and string_value in html:
                observations.append({"type": "reflection", "value": string_value, "confidence": 0.85})

        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in observations:
            key = (str(item.get("type", "")), str(item.get("value", "")))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)

        stdout = "\n".join(
            [
                f"URL: {final_url}",
                f"Title: {title}",
                "Body:",
                html[:2000],
            ]
        )
        return {
            "observations": deduped,
            "stdout": stdout,
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin_browser",
        }
