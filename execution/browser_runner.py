from __future__ import annotations

from contextvars import ContextVar
import copy
from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import secrets
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from sage.core.scope_guard import ScopeGuard
from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded
from sage.core.xss_escalator import classify_reflection_context, escalate_xss_payloads
from sage.execution.browser_actions import execute_browser_actions, normalize_browser_actions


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
    # In-memory session handoff for authenticated benchmark/browser validation. These values
    # are configured directly on the runtime and never serialized into planner steps.
    session_cookies: list[dict[str, Any]] = field(default_factory=list, repr=False)
    session_storage_state: dict[str, Any] = field(default_factory=dict, repr=False)
    session_storage: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    identity_storage_states: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    identity_session_storage: dict[str, dict[str, dict[str, str]]] = field(
        default_factory=dict,
        repr=False,
    )
    default_identity: str = ""
    request_budget: HTTPRequestBudget | None = None
    ignore_https_errors: bool = False
    _run_metrics: ContextVar[dict[str, Any] | None] = field(
        default_factory=lambda: ContextVar("sage_browser_run_metrics", default=None),
        init=False,
        repr=False,
    )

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

    def _new_context(self, browser: Any, identity_name: str = "") -> Any:
        identity_name = str(identity_name or "").strip()
        if identity_name:
            if identity_name not in self.identity_storage_states:
                raise ValueError(f"browser identity is not configured: {identity_name}")
            storage_state = self.identity_storage_states[identity_name]
            session_storage = self.identity_session_storage.get(identity_name, {})
        else:
            storage_state = self.session_storage_state
            session_storage = self.session_storage
        context_options: dict[str, Any] = {}
        if self.ignore_https_errors:
            context_options["ignore_https_errors"] = True
        if storage_state:
            context_options["storage_state"] = copy.deepcopy(storage_state)
        context = browser.new_context(**context_options) if context_options else browser.new_context()
        if self.session_cookies and not identity_name:
            context.add_cookies(list(self.session_cookies))
        if session_storage and hasattr(context, "add_init_script"):
            storage_json = json.dumps(session_storage, ensure_ascii=True).replace("</", "<\\/")
            context.add_init_script(
                script=(
                    "(() => { const stores = " + storage_json + "; "
                    "const values = stores[location.origin] || {}; "
                    "for (const [key, value] of Object.entries(values)) sessionStorage.setItem(key, value); })();"
                )
            )
        tracker = self._run_metrics.get()
        if tracker is not None and hasattr(context, "route"):
            tracker["metering_active"] = True

            def request_key(request: Any) -> object:
                """Return Playwright's stable protocol id across event wrapper objects."""
                implementation = getattr(request, "_impl_obj", None)
                guid = getattr(implementation, "_guid", None) or getattr(request, "_guid", None)
                return str(guid) if guid else id(request)

            def release_request(request: Any) -> None:
                lease = tracker["active_leases"].pop(request_key(request), None)
                if lease is not None:
                    lease.close()

            supports_lifecycle = hasattr(context, "on")
            if supports_lifecycle:
                context.on("requestfinished", release_request)
                context.on("requestfailed", release_request)

            def meter_request(route: Any, request: Any) -> None:
                request_url = str(getattr(request, "url", "") or "")
                if not request_url.startswith(("http://", "https://")):
                    route.continue_()
                    return
                allowlist = tracker.get("allowlist", [])
                decision = self.scope_guard.evaluate(request_url, allowlist)
                if allowlist and not decision.allowed:
                    tracker["scope_denied"] += 1
                    tracker["error"] = (
                        f"browser request out of scope: {request_url} ({decision.reason})"
                    )
                    route.abort("blockedbyclient")
                    return
                try:
                    lease = None
                    if self.request_budget is not None:
                        if supports_lifecycle:
                            # The first request in this browser context may safely wait for
                            # slots held by other runner threads. Once this context has an
                            # in-flight request, waiting here would deadlock its own
                            # Playwright completion event, so excess subresources fail fast.
                            if tracker["active_leases"]:
                                lease = self.request_budget.try_open_request_nowait(
                                    channel="browser"
                                )
                            else:
                                lease = self.request_budget.open_request(channel="browser")
                            if lease is None:
                                tracker["concurrency_denied"] += 1
                                route.abort("blockedbyclient")
                                return
                            tracker["active_leases"][request_key(request)] = lease
                        else:
                            lease = self.request_budget.open_request(channel="browser")
                    tracker["requests"] += 1
                    route.continue_()
                    if lease is not None and not supports_lifecycle:
                        lease.close()
                except HTTPRequestBudgetExceeded as exc:
                    tracker["budget_exhausted"] = True
                    tracker["error"] = str(exc)
                    route.abort("blockedbyclient")

            context.route("**/*", meter_request)
        return context

    def run(self, step: dict, tool: dict) -> dict:
        raw_allowlist = step.get("scope_allowlist") or []
        if isinstance(raw_allowlist, str):
            raw_allowlist = [raw_allowlist]
        tracker: dict[str, Any] = {
            "requests": 0,
            "budget_exhausted": False,
            "error": "",
            "metering_active": False,
            "scope_denied": 0,
            "concurrency_denied": 0,
            "allowlist": [
                str(item).strip()
                for item in raw_allowlist
                if str(item).strip()
            ],
            "active_leases": {},
        }
        token = self._run_metrics.set(tracker)
        try:
            result = self._run(step, tool)
        except HTTPRequestBudgetExceeded as exc:
            tracker["budget_exhausted"] = True
            tracker["error"] = str(exc)
            result = {
                "observations": [],
                "stdout": "",
                "stderr": str(exc),
                "exit_code": 75,
                "runner": "builtin_browser",
            }
        finally:
            for lease in list(tracker["active_leases"].values()):
                lease.close()
            tracker["active_leases"].clear()
            self._run_metrics.reset(token)
        request_count = max(0, int(tracker["requests"]))
        result["http_requests"] = request_count
        result["http_response_bytes"] = 0
        result["network_request_channels"] = {"browser": request_count} if request_count else {}
        result["network_accounting"] = "exact" if tracker["metering_active"] else "unavailable"
        result["network_denied_requests"] = int(tracker["scope_denied"]) + int(
            tracker["concurrency_denied"]
        )
        if tracker["budget_exhausted"]:
            result["budget_exhausted"] = True
            result["exit_code"] = 75
            result["stderr"] = str(tracker["error"] or "browser request budget exhausted")
        elif tracker["scope_denied"] and int(result.get("exit_code", 0) or 0) != 0:
            result["exit_code"] = 403
            result["stderr"] = str(tracker["error"] or "browser request out of scope")
        return result

    def _run(self, step: dict, tool: dict) -> dict:
        kind = str(tool.get("runners", {}).get("builtin_browser", {}).get("kind", "")).strip()
        if kind == "dom_xss_probe":
            return self._run_dom_xss_probe(step)
        request_cfg = step.get("params", {}) or {}
        identity_name = str(request_cfg.get("identity", "") or "").strip()
        target = str(step.get("target", ""))
        url = self._build_url(target, request_cfg)
        timeout = int(step.get("timeout_sec", 60))
        fill = self._normalize_mapping(request_cfg.get("fill"))
        click_selector = str(request_cfg.get("click", "") or "").strip()
        actions = normalize_browser_actions(request_cfg.get("actions"))
        wait_until = str(request_cfg.get("wait_until", "networkidle") or "networkidle")

        try:
            with self._sync_playwright()() as p:
                browser = p.chromium.launch(headless=True)
                context = self._new_context(browser, identity_name)
                page = context.new_page()
                page.goto(url, wait_until=wait_until, timeout=timeout * 1000)
                for selector, value in fill.items():
                    page.fill(str(selector), str(value))
                if click_selector:
                    page.click(click_selector)
                    page.wait_for_load_state(wait_until, timeout=timeout * 1000)
                action_trace = execute_browser_actions(page, actions, timeout_ms=min(timeout * 1000, 10000))
                html = page.content()
                final_url = page.url
                title = page.title()
                context.close()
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
                "Actions: " + (", ".join(action_trace) if action_trace else "none"),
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
        identity_name = str(request_cfg.get("identity", "") or "").strip()
        target = str(step.get("target", ""))
        url = self._build_url(target, request_cfg)
        param = str(request_cfg.get("param", "") or "")
        timeout = int(step.get("timeout_sec", 30))
        allowlist = step.get("scope_allowlist") or []

        if allowlist and not self.scope_guard.allow(target=url, allowlist=allowlist):
            return {"observations": [], "stdout": f"blocked: {url} out of scope", "stderr": "scope", "exit_code": 1, "runner": "builtin_browser"}

        requested_marker = str(request_cfg.get("marker", "") or "")
        marker = (
            requested_marker
            if re.fullmatch(r"[A-Za-z0-9_-]{6,128}", requested_marker)
            else f"SAGEXSS{secrets.token_hex(6)}"
        )
        set_marker = f"console.log('{marker}');window.__SAGE_XSS='{marker}'"
        default_payloads = [
            f'<img src=x onerror="{set_marker}">',
            f'"><img src=x onerror="{set_marker}">',
            f'<svg onload="{set_marker}">',
            f"<script>{set_marker}</script>",
        ]
        explicit = [str(p) for p in (request_cfg.get("payloads") or []) if str(p)]
        include_defaults = bool(request_cfg.get("include_default_payloads", True))
        payloads = (explicit + default_payloads) if explicit and include_defaults else (explicit or list(default_payloads))
        escalate = bool(request_cfg.get("escalate", False))
        interaction_fallback = bool(request_cfg.get("interaction_fallback", True))
        structured_actions = normalize_browser_actions(request_cfg.get("actions"))
        xss_mode = str(request_cfg.get("xss_mode", "reflected") or "reflected").lower()
        screenshot_path = str(request_cfg.get("screenshot_path", "") or "").strip()
        # Text-like inputs an interaction-driven payload can be typed into (covers SPA search
        # boxes whose value is later rendered into the DOM — the KEPCO/WebSquare class).
        input_selector = "input[type=text], input[type=search], input:not([type]), textarea"

        executed_via = None
        stdout_lines = [f"dom_xss_probe {url} param={param!r} marker={marker}"]
        console_messages: list[str] = []
        proof_dom = ""
        saved_screenshot = ""

        def watch_console(page) -> None:
            def record(message) -> None:
                try:
                    text = message.text if isinstance(message.text, str) else message.text()
                except Exception:
                    text = str(message)
                if text and text not in console_messages:
                    console_messages.append(text[:500])

            page.on("console", record)

        def capture_proof(page) -> None:
            nonlocal proof_dom, saved_screenshot
            try:
                proof_dom = str(page.content() or "")[:50000]
            except Exception:
                proof_dom = ""
            if not screenshot_path:
                return
            path = Path(screenshot_path)
            if path.suffix.lower() != ".png":
                stdout_lines.append("screenshot skipped: output must end in .png")
                return
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(path), full_page=False)
                saved_screenshot = str(path)
            except Exception as exc:
                stdout_lines.append(f"screenshot failed: {exc}")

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
                context = self._new_context(browser, identity_name)
                try:
                    # Escalation — when a reflection is stuck at "suspected", classify where our
                    # input lands and prepend context-tailored payloads (LLM-proposed if wired,
                    # else deterministic). Execution is still confirmed below, so no new FPs.
                    if escalate and param:
                        try:
                            benign = f"SAGEREF{secrets.token_hex(4)}"
                            probe_page = context.new_page()
                            watch_console(probe_page)
                            probe_page.goto(self._inject(url, param, benign), wait_until="load", timeout=timeout * 1000)
                            html = probe_page.content()
                            probe_page.close()
                            reflection_context = classify_reflection_context(html, benign)
                            escalated = escalate_xss_payloads(reflection_context, set_marker, llm=self.llm)
                            payloads = escalated + [p for p in payloads if p not in escalated]
                            stdout_lines.append(f"escalate: context={reflection_context} +{len(escalated)} payloads")
                        except Exception:
                            stdout_lines.append("escalate: skipped (probe failed)")

                    # Mode A — URL injection (query + fragment): classic reflected / hash DOM XSS.
                    if param and executed_via is None:
                        for payload in payloads:
                            page = context.new_page()
                            watch_console(page)
                            dialogs: list[str] = []
                            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                            try:
                                page.goto(self._inject(url, param, payload), wait_until="load", timeout=timeout * 1000)
                                hit = check(page) or any(marker in d for d in dialogs)
                                if hit:
                                    capture_proof(page)
                            except Exception:
                                hit = False
                            finally:
                                page.close()
                            if hit:
                                executed_via = f"url:{param}"
                                break

                    # Mode B — a planner-provided, bounded interaction sequence. Payloads are
                    # substituted only into {{payload}} values; no JavaScript/evaluate action
                    # exists in the DSL, so custom SPA flows stay reviewable and deterministic.
                    if structured_actions and executed_via is None:
                        for payload in payloads[:4]:
                            page = context.new_page()
                            watch_console(page)
                            dialogs = []
                            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                            try:
                                page.goto(url, wait_until="load", timeout=timeout * 1000)
                                trace = execute_browser_actions(
                                    page,
                                    structured_actions,
                                    variables={"payload": payload, "marker": marker},
                                    timeout_ms=min(timeout * 1000, 10000),
                                )
                                stdout_lines.append("actions: " + ", ".join(trace))
                                hit = check(page) or any(marker in dialog for dialog in dialogs)
                                if hit:
                                    capture_proof(page)
                            except Exception:
                                hit = False
                            finally:
                                page.close()
                            if hit:
                                executed_via = "structured_actions"
                                break

                    # Mode C — interaction fallback: type the payload into on-page inputs and submit, so
                    # sinks only reachable after a form/search action (SPA) are exercised.
                    if interaction_fallback and executed_via is None:
                        try:
                            discover = context.new_page()
                            discover.goto(url, wait_until="load", timeout=timeout * 1000)
                            input_count = min(discover.locator(input_selector).count(), 3)
                            discover.close()
                        except Exception:
                            input_count = 0
                        for index in range(input_count):
                            if executed_via is not None:
                                break
                            for payload in payloads[:2]:
                                page = context.new_page()
                                watch_console(page)
                                dialogs = []
                                page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                                try:
                                    page.goto(url, wait_until="load", timeout=timeout * 1000)
                                    field = page.locator(input_selector).nth(index)
                                    field.fill(payload, timeout=5000)
                                    field.press("Enter")
                                    hit = check(page) or any(marker in d for d in dialogs)
                                    if hit:
                                        capture_proof(page)
                                except Exception:
                                    hit = False
                                finally:
                                    page.close()
                                if hit:
                                    executed_via = f"form_input#{index}"
                                    break
                finally:
                    context.close()
                    browser.close()
        except Exception as exc:
            return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": str(exc), "exit_code": 1, "runner": "builtin_browser"}

        observations: list[dict[str, Any]] = []
        if executed_via is not None:
            stdout_lines.append(f"EXECUTED via {executed_via}")
            observations.append(
                {
                    "type": "diff_finding",
                    "value": "StoredXSS" if xss_mode == "stored" else "ReflectedXSS",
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
            "poc_evidence": {
                "marker": marker,
                "executed_via": executed_via,
                "console": console_messages[:50],
                "dom": proof_dom,
                "screenshot_path": saved_screenshot,
            },
        }
