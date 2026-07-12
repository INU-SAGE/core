from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
import secrets
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from sage.core.scope_guard import ScopeGuard
from sage.core.xss_escalator import classify_reflection_context, escalate_xss_payloads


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
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    # Optional LLM used only to *propose* context-tailored XSS payloads when a reflection is
    # stuck at "suspected". Execution is still confirmed deterministically, so it cannot add
    # false positives. None => deterministic heuristic escalation only.
    llm: Any = None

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
        kind = str(tool.get("runners", {}).get("builtin_browser", {}).get("kind", "")).strip()
        if kind == "dom_xss_probe":
            return self._run_dom_xss_probe(step)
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

    @staticmethod
    def _inject(url: str, param: str, payload: str) -> str:
        """Return ``url`` with ``param`` set to ``payload`` in the query and the fragment set to
        ``payload`` too (covers reflected sinks and DOM sinks that read ``location.hash``)."""
        parts = urlparse(url)
        query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
        query.append((param, payload))
        return urlunparse(parts._replace(query=urlencode(query), fragment=payload))

    def _run_dom_xss_probe(self, step: dict) -> dict:
        """Confirm client-side XSS by executing candidate payloads in a real browser.

        Unlike response-only probing, this renders the page and runs JavaScript, so it proves
        *execution* of reflected/DOM-sink XSS (the class dynamic HTTP and SAST can only
        suspect). Each payload sets a unique window marker on execution; if the marker is
        present after render, XSS is confirmed. Requires playwright/chromium.
        """
        request_cfg = step.get("params", {}) or {}
        target = str(step.get("target", ""))
        url = self._build_url(target, request_cfg)
        param = str(request_cfg.get("param", "") or "")
        timeout = int(step.get("timeout_sec", 30))
        allowlist = step.get("scope_allowlist") or []

        if allowlist and not self.scope_guard.allow(target=url, allowlist=allowlist):
            return {"observations": [], "stdout": f"blocked: {url} out of scope", "stderr": "scope", "exit_code": 1, "runner": "builtin_browser"}

        marker = f"SAGEXSS{secrets.token_hex(6)}"
        set_marker = f"window.__SAGE_XSS='{marker}'"
        default_payloads = [
            f'<img src=x onerror="{set_marker}">',
            f'"><img src=x onerror="{set_marker}">',
            f'<svg onload="{set_marker}">',
            f"<script>{set_marker}</script>",
        ]
        explicit = [str(p) for p in (request_cfg.get("payloads") or []) if str(p)]
        payloads = (explicit + default_payloads) if explicit else list(default_payloads)
        escalate = bool(request_cfg.get("escalate", False))
        # Text-like inputs an interaction-driven payload can be typed into (covers SPA search
        # boxes whose value is later rendered into the DOM — the KEPCO/WebSquare class).
        input_selector = "input[type=text], input[type=search], input:not([type]), textarea"

        executed_via = None
        stdout_lines = [f"dom_xss_probe {url} param={param!r} marker={marker}"]

        def check(page) -> bool:
            try:
                page.wait_for_timeout(300)
                if page.evaluate("window.__SAGE_XSS || null") == marker:
                    return True
            except Exception:
                return False
            return False

        try:
            with self._sync_playwright()() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    # Escalation — when a reflection is stuck at "suspected", classify where our
                    # input lands and prepend context-tailored payloads (LLM-proposed if wired,
                    # else deterministic). Execution is still confirmed below, so no new FPs.
                    if escalate and param:
                        try:
                            benign = f"SAGEREF{secrets.token_hex(4)}"
                            probe_page = browser.new_page()
                            probe_page.goto(self._inject(url, param, benign), wait_until="load", timeout=timeout * 1000)
                            html = probe_page.content()
                            probe_page.close()
                            context = classify_reflection_context(html, benign)
                            escalated = escalate_xss_payloads(context, set_marker, llm=self.llm)
                            payloads = escalated + [p for p in payloads if p not in escalated]
                            stdout_lines.append(f"escalate: context={context} +{len(escalated)} payloads")
                        except Exception:
                            stdout_lines.append("escalate: skipped (probe failed)")

                    # Mode A — URL injection (query + fragment): classic reflected / hash DOM XSS.
                    if param and executed_via is None:
                        for payload in payloads:
                            page = browser.new_page()
                            dialogs: list[str] = []
                            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                            try:
                                page.goto(self._inject(url, param, payload), wait_until="load", timeout=timeout * 1000)
                                hit = check(page) or any(marker in d for d in dialogs)
                            except Exception:
                                hit = False
                            finally:
                                page.close()
                            if hit:
                                executed_via = f"url:{param}"
                                break

                    # Mode B — interaction: type the payload into on-page inputs and submit, so
                    # sinks only reachable after a form/search action (SPA) are exercised.
                    if executed_via is None:
                        try:
                            discover = browser.new_page()
                            discover.goto(url, wait_until="load", timeout=timeout * 1000)
                            input_count = min(discover.locator(input_selector).count(), 3)
                            discover.close()
                        except Exception:
                            input_count = 0
                        for index in range(input_count):
                            if executed_via is not None:
                                break
                            for payload in payloads[:2]:
                                page = browser.new_page()
                                dialogs = []
                                page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                                try:
                                    page.goto(url, wait_until="load", timeout=timeout * 1000)
                                    field = page.locator(input_selector).nth(index)
                                    field.fill(payload, timeout=5000)
                                    field.press("Enter")
                                    hit = check(page) or any(marker in d for d in dialogs)
                                except Exception:
                                    hit = False
                                finally:
                                    page.close()
                                if hit:
                                    executed_via = f"form_input#{index}"
                                    break
                finally:
                    browser.close()
        except Exception as exc:
            return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": str(exc), "exit_code": 1, "runner": "builtin_browser"}

        observations: list[dict[str, Any]] = []
        if executed_via is not None:
            stdout_lines.append(f"EXECUTED via {executed_via}")
            observations.append(
                {
                    "type": "diff_finding",
                    "value": "ReflectedXSS",
                    "status": "confirmed",
                    "confidence": 0.95,
                    "rationale": "A crafted payload executed JavaScript in a real browser (unique window marker set), proving cross-site scripting.",
                    "signals": ["browser_executed_marker", f"vector:{executed_via}"],
                }
            )
        else:
            stdout_lines.append("no payload executed")

        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin_browser",
        }
