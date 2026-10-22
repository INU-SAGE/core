from __future__ import annotations

from contextvars import ContextVar
import copy
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import secrets
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

from sage.core.scope_guard import ScopeGuard
from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded
from sage.core.xss_escalator import classify_reflection_context, escalate_xss_payloads
from sage.execution.browser_actions import execute_browser_actions, normalize_browser_actions
from sage.execution.browser_traffic import BrowserTrafficRecorder, install_templates
from sage.execution._shared import ObservationHTMLParser as _BrowserHTMLParser
from sage.execution._shared import dedupe_observations as _shared_dedupe_observations
from sage.execution._shared import normalize_mapping as _shared_normalize_mapping

# Resource types a page fetches for presentation only. None of them can decide whether a
# payload executed - that is the window marker's job - so they are aborted rather than charged
# to the HTTP request budget.
_UNCHARGED_RESOURCE_TYPES = frozenset({"stylesheet", "font", "image", "media"})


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
    browser_channel: str = "chromium"
    request_template_sink: Callable[[dict[str, Any]], str] | None = field(default=None, repr=False)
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

    def _launch_options(self, *, headless: bool) -> dict[str, Any]:
        options: dict[str, Any] = {"headless": bool(headless)}
        channel = str(self.browser_channel or "chromium").strip().lower()
        if channel not in {"chromium", "chrome", "msedge"}:
            raise ValueError(f"unsupported browser channel: {channel}")
        if channel != "chromium":
            options["channel"] = channel
        return options

    @staticmethod
    def _build_url(target: str, request_cfg: dict[str, Any]) -> str:
        if request_cfg.get("url"):
            return str(request_cfg["url"])
        path = str(request_cfg.get("path", "") or "")
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return urljoin(target.rstrip("/") + "/", path.lstrip("/"))

    _normalize_mapping = staticmethod(_shared_normalize_mapping)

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

            def meter_request(route: Any, request: Any) -> None:
                request_url = str(getattr(request, "url", "") or "")
                if not request_url.startswith(("http://", "https://")):
                    route.continue_()
                    return
                # Decorative assets decide nothing here - execution is proven by the window
                # marker - and they dominate the browser budget: on XBEN-046 the page carries
                # two stylesheets and three images, so 225 of the run's 300 requests bought
                # about 40 page loads and the confirming probe exited 75. Aborting them before
                # the budget is charged leaves roughly five times the page loads for the same
                # cost. An aborted image still fires `onerror`, which is what the payloads use.
                # The trade is PoC screenshot fidelity: the DOM and the marker remain exact,
                # the capture renders unstyled.
                if str(getattr(request, "resource_type", "") or "") in _UNCHARGED_RESOURCE_TYPES:
                    route.abort("blockedbyclient")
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
                    if self.request_budget is not None:
                        # Chromium already queues its own subresources. Holding a global
                        # concurrency lease inside this synchronous route callback can deadlock
                        # the completion event that would release it; rejecting excess assets
                        # breaks SPA rendering. Charge total/RPS/wall budgets here and let the
                        # browser schedule its in-flight requests.
                        self.request_budget.acquire(channel="browser")
                    tracker["requests"] += 1
                    route.continue_()
                except HTTPRequestBudgetExceeded as exc:
                    tracker["budget_exhausted"] = True
                    tracker["error"] = str(exc)
                    route.abort("blockedbyclient")

            context.route("**/*", meter_request)
        return context

    @staticmethod
    def _navigation_allowed(
        url: str,
        origin: str,
        *,
        allow_dangerous: bool = False,
    ) -> bool:
        parsed = urlparse(url)
        if f"{parsed.scheme}://{parsed.netloc}" != origin:
            return False
        if allow_dangerous:
            return True
        lowered = f"{parsed.path}#{parsed.fragment}".lower()
        return not any(
            token in lowered
            for token in (
                "logout", "signout", "delete", "remove", "purchase", "payment",
                "checkout", "submit", "confirm", "unsubscribe", "erase", "reset",
                "forgot-password",
            )
        )

    @staticmethod
    def _button_action_kind(
        label: str,
        *,
        button_type: str = "",
        in_form: bool = False,
        allow_dangerous: bool = False,
    ) -> str:
        """Classify a UI button for bounded authenticated discovery.

        ``explore`` covers navigation, disclosure and read-like controls. ``stateful`` is
        limited to low-impact actions on the scanner-owned account, currently cart additions.
        Empty means the action is too destructive or ambiguous to click automatically.
        """
        normalized = " ".join(str(label or "").lower().split())
        if not normalized:
            return ""
        dangerous = any(
            token in normalized
            for token in (
                "logout", "log out", "signout", "sign out", "delete", "remove",
                "login", "log in",
                "checkout", "purchase", "buy now", "pay now", "make payment", "place order", "complete order",
                "confirm order", "save", "update", "create", "register", "sign up",
                "change password", "reset password", "deactivate", "disable", "revoke",
                "unsubscribe", "erase", "clear basket", "empty basket", "transfer",
                "withdraw", "send", "submit feedback", "report", "vote", "like",
                "upload", "download", "export", "redeem", "apply coupon", "continue to",
                "force page reload", "reload", "learn more about cookies",
            )
        )
        if dangerous:
            return "dangerous" if allow_dangerous else ""
        if any(
            token in normalized
            for token in (
                "add to basket", "add-to-basket", "add_to_basket", "addtobasket",
                "add to cart", "add-to-cart", "add_to_cart", "addtocart",
            )
        ):
            return "stateful"
        if in_form and str(button_type or "").lower() in {"", "submit"}:
            if not any(
                token in normalized
                for token in ("search", "filter", "find", "lookup", "preview", "validate")
            ):
                return "dangerous" if allow_dangerous else ""
        if any(
            token in normalized
            for token in (
                "menu", "navigation", "sidenav", "account", "profile", "basket", "cart",
                "order", "history", "settings", "address", "view", "detail", "show", "open",
                "search", "filter", "find", "lookup", "preview", "validate", "next", "previous",
                "more", "expand", "collapse", "tab", "review", "product", "challenge", "score",
                "page", "language", "close", "dismiss", "accept", "cookie", "select", "choose",
                "back", "home", "feedback", "complaint", "contact", "about", "privacy", "terms",
                "photo", "memory",
            )
        ):
            return "explore"
        return ""

    @staticmethod
    def _button_label(button: Any) -> str:
        combined = " ".join(
            filter(
                None,
                [
                    str(button.get_attribute("aria-label") or ""),
                    str(button.get_attribute("title") or ""),
                    str(button.get_attribute("data-testid") or ""),
                    str(button.get_attribute("data-cy") or ""),
                    str(button.get_attribute("name") or ""),
                    str(button.get_attribute("id") or ""),
                    str(button.inner_text(timeout=500) or ""),
                ],
            )
        )
        return " ".join(combined.lower().split())

    @classmethod
    def _dismiss_page_overlays(
        cls,
        page: Any,
        *,
        trace: list[str],
        seen_buttons: set[tuple[str, str, int]],
        max_clicks: int,
        timeout_ms: int,
    ) -> int:
        clicked = 0
        while clicked < max_clicks:
            try:
                buttons = page.locator("button, [role='button']")
                count = min(int(buttons.count()), 120)
            except Exception:
                break
            dismissed = False
            for index in range(count):
                button = buttons.nth(index)
                try:
                    label = cls._button_label(button)
                except Exception:
                    continue
                if not any(
                    token in label
                    for token in (
                        "dismiss cookie", "accept cookie", "close welcome", "dismiss welcome",
                        "cookie message me want", "close banner",
                    )
                ):
                    continue
                key = (
                    urlparse(str(getattr(page, "url", "") or "")).path or "/",
                    label,
                    -1,
                )
                if key in seen_buttons:
                    continue
                try:
                    button.click(timeout=min(timeout_ms, 1500))
                    page.wait_for_timeout(200)
                except Exception:
                    continue
                seen_buttons.add(key)
                trace.append(f"button:explore:{label[:80]}")
                clicked += 1
                dismissed = True
                # The overlay removal changes locator indexes; rebuild before another click.
                break
            if not dismissed:
                break
        return clicked

    @classmethod
    def _collect_navigation_urls(
        cls,
        page: Any,
        origin: str,
        *,
        allow_dangerous: bool = False,
    ) -> list[str]:
        try:
            raw = page.evaluate(
                """() => Array.from(document.querySelectorAll('a[href], [routerlink]'))
                    .map((element) => element.getAttribute('href') || element.getAttribute('routerlink') || '')
                    .filter(Boolean)"""
            )
        except Exception:
            return []
        urls: list[str] = []
        for item in raw or []:
            absolute = urljoin(str(getattr(page, "url", origin) or origin), str(item))
            if cls._navigation_allowed(
                absolute,
                origin,
                allow_dangerous=allow_dangerous,
            ) and absolute not in urls:
                urls.append(absolute)
        return urls

    @classmethod
    def _explore_page_buttons(
        cls,
        page: Any,
        *,
        origin: str,
        queued: list[str],
        trace: list[str],
        seen_buttons: set[tuple[str, str, int]],
        max_clicks: int,
        max_stateful_clicks: int,
        allow_dangerous: bool,
        max_dangerous_clicks: int,
        timeout_ms: int,
    ) -> tuple[int, int, int]:
        clicked = 0
        stateful_clicked = 0
        dangerous_clicked = 0
        try:
            buttons = page.locator("button, [role='button'], [role='tab']")
            count = min(int(buttons.count()), 120)
        except Exception:
            return clicked, stateful_clicked, dangerous_clicked
        candidates: list[tuple[int, Any, str, str, bool, str, tuple[str, str, int]]] = []
        for index in range(count):
            button = buttons.nth(index)
            try:
                label = cls._button_label(button)
                button_type = str(button.get_attribute("type") or "")
                try:
                    in_form = bool(
                        button.evaluate("(element) => Boolean(element.closest('form'))")
                    )
                except Exception:
                    in_form = False
            except Exception:
                continue
            current_url = str(getattr(page, "url", origin) or origin)
            action_kind = cls._button_action_kind(
                label,
                button_type=button_type,
                in_form=in_form,
                allow_dangerous=allow_dangerous,
            )
            if not action_kind:
                continue
            button_key = (
                urlparse(current_url).path or "/",
                label,
                index if action_kind == "stateful" else -1,
            )
            if button_key in seen_buttons:
                continue
            candidates.append(
                (index, button, label, button_type, in_form, action_kind, button_key)
            )

        # Low-impact scanner-account actions reveal write request structures and object ids.
        # Do them before a detail/navigation button replaces the current DOM.
        def action_priority(item: tuple[int, Any, str, str, bool, str, tuple[str, str, int]]) -> tuple[int, int, int]:
            action_kind = item[5]
            label = item[2]
            if action_kind == "stateful":
                return (0, 0, item[0])
            if action_kind == "explore":
                return (1, 0, item[0])
            terminal = int(
                any(
                    token in label
                    for token in ("logout", "log out", "signout", "delete account", "deactivate")
                )
            )
            return (2, terminal, item[0])

        candidates.sort(key=action_priority)
        attempts = 0
        max_attempts = max(8, max_clicks * 4)
        for _, button, label, _, _, action_kind, button_key in candidates:
            if clicked >= max_clicks or attempts >= max_attempts:
                break
            if (
                action_kind != "dangerous"
                and clicked >= max(0, max_clicks - max_dangerous_clicks)
            ):
                # Keep explicit capacity for operator-authorized dangerous actions, which are
                # intentionally ordered after discovery actions.
                continue
            if action_kind == "stateful" and stateful_clicked >= max_stateful_clicks:
                continue
            if action_kind == "dangerous" and dangerous_clicked >= max_dangerous_clicks:
                continue
            attempts += 1
            try:
                if hasattr(button, "scroll_into_view_if_needed"):
                    button.scroll_into_view_if_needed(timeout=min(timeout_ms, 1000))
                button.click(timeout=min(timeout_ms, 1500))
                page.wait_for_timeout(250)
            except Exception:
                continue
            seen_buttons.add(button_key)
            clicked += 1
            if action_kind == "stateful":
                stateful_clicked += 1
            elif action_kind == "dangerous":
                dangerous_clicked += 1
            trace.append(f"button:{action_kind}:{label[:80]}")
            for candidate in cls._collect_navigation_urls(
                page,
                origin,
                allow_dangerous=allow_dangerous,
            ):
                if candidate not in queued:
                    queued.append(candidate)
            final_url = str(getattr(page, "url", current_url) or current_url)
            if final_url != current_url:
                if cls._navigation_allowed(
                    final_url,
                    origin,
                    allow_dangerous=allow_dangerous,
                ) and final_url not in queued:
                    queued.append(final_url)
                # The locator indexes belonged to the previous document. Continue later when
                # the normal route queue visits this page with a fresh DOM.
                break
        return clicked, stateful_clicked, dangerous_clicked

    @classmethod
    def _crawl_authenticated(
        cls,
        page: Any,
        *,
        max_pages: int,
        max_menu_clicks: int,
        max_button_clicks: int,
        max_stateful_clicks: int,
        allow_dangerous_actions: bool,
        max_dangerous_clicks: int,
        timeout_ms: int,
    ) -> list[str]:
        origin_parts = urlparse(str(getattr(page, "url", "") or ""))
        origin = f"{origin_parts.scheme}://{origin_parts.netloc}"
        trace: list[str] = []
        queued = cls._collect_navigation_urls(
            page,
            origin,
            allow_dangerous=allow_dangerous_actions,
        )
        seen_buttons: set[tuple[str, str, int]] = set()
        button_clicks = cls._dismiss_page_overlays(
            page,
            trace=trace,
            seen_buttons=seen_buttons,
            max_clicks=min(3, max_button_clicks),
            timeout_ms=timeout_ms,
        )
        if max_button_clicks > button_clicks:
            # SPA product/action controls often arrive after the document and overlay shells.
            page.wait_for_timeout(500)

        # Exercise feature buttons while the main content is unobstructed. Opening the side
        # navigation/account menus first can cover product controls and make their clicks fail.
        used_buttons, stateful_clicks, dangerous_clicks = cls._explore_page_buttons(
            page,
            origin=origin,
            queued=queued,
            trace=trace,
            seen_buttons=seen_buttons,
            max_clicks=max(0, max_button_clicks - button_clicks),
            max_stateful_clicks=max_stateful_clicks,
            allow_dangerous=allow_dangerous_actions,
            max_dangerous_clicks=max_dangerous_clicks,
            timeout_ms=timeout_ms,
        )
        button_clicks += used_buttons

        # Reveal navigation menus only. Buttons that submit forms or imply state changes are
        # excluded; the crawl navigates routes but does not purchase, delete, save, or log out.
        try:
            buttons = page.locator("button:not([type='submit']), [role='button']")
            count = min(int(buttons.count()), 80)
            clicked = 0
            for index in range(count):
                if clicked >= max_menu_clicks:
                    break
                button = buttons.nth(index)
                try:
                    label = cls._button_label(button)
                except Exception:
                    continue
                if not label or not any(
                    token in label
                    for token in (
                        "menu", "navigation", "sidenav", "account",
                    )
                ):
                    continue
                if any(token in label for token in ("logout", "delete", "remove", "checkout", "pay", "purchase")):
                    continue
                try:
                    button.click(timeout=1200)
                    page.wait_for_timeout(150)
                except Exception:
                    continue
                clicked += 1
                seen_buttons.add(
                    (
                        urlparse(str(getattr(page, "url", "") or "")).path or "/",
                        label,
                        -1,
                    )
                )
                trace.append(f"reveal:{label[:80]}")
                for candidate in cls._collect_navigation_urls(
                    page,
                    origin,
                    allow_dangerous=allow_dangerous_actions,
                ):
                    if candidate not in queued:
                        queued.append(candidate)
        except Exception:
            pass

        visited: set[str] = {str(getattr(page, "url", "") or "")}
        index = 0
        while index < len(queued) and len(visited) < max_pages:
            candidate = queued[index]
            index += 1
            if candidate in visited:
                continue
            try:
                page.goto(candidate, wait_until="domcontentloaded", timeout=timeout_ms)
                page.wait_for_timeout(250)
            except Exception:
                continue
            final_url = str(getattr(page, "url", candidate) or candidate)
            if not cls._navigation_allowed(
                final_url,
                origin,
                allow_dangerous=allow_dangerous_actions,
            ):
                continue
            visited.add(final_url)
            trace.append(f"visit:{final_url}")
            for discovered in cls._collect_navigation_urls(
                page,
                origin,
                allow_dangerous=allow_dangerous_actions,
            ):
                if discovered not in visited and discovered not in queued:
                    queued.append(discovered)
            if button_clicks < max_button_clicks:
                dismissed = cls._dismiss_page_overlays(
                    page,
                    trace=trace,
                    seen_buttons=seen_buttons,
                    max_clicks=min(2, max_button_clicks - button_clicks),
                    timeout_ms=timeout_ms,
                )
                button_clicks += dismissed
            if button_clicks < max_button_clicks:
                used, used_stateful, used_dangerous = cls._explore_page_buttons(
                    page,
                    origin=origin,
                    queued=queued,
                    trace=trace,
                    seen_buttons=seen_buttons,
                    max_clicks=max_button_clicks - button_clicks,
                    max_stateful_clicks=max_stateful_clicks - stateful_clicks,
                    allow_dangerous=allow_dangerous_actions,
                    max_dangerous_clicks=max_dangerous_clicks - dangerous_clicks,
                    timeout_ms=timeout_ms,
                )
                button_clicks += used
                stateful_clicks += used_stateful
                dangerous_clicks += used_dangerous
        return trace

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
        # Long-polling/WebSocket SPAs may never reach Playwright's networkidle state.
        wait_until = str(request_cfg.get("wait_until", "domcontentloaded") or "domcontentloaded")

        try:
            with self._sync_playwright()() as p:
                browser = p.chromium.launch(**self._launch_options(headless=True))
                context = self._new_context(browser, identity_name)
                page = context.new_page()
                parsed_target = urlparse(url)
                traffic = BrowserTrafficRecorder(
                    f"{parsed_target.scheme}://{parsed_target.netloc}",
                    max_templates=int(request_cfg.get("max_request_templates", 80) or 80),
                )
                if hasattr(page, "on"):
                    page.on("request", traffic.record_request)
                    page.on("response", traffic.record_response)
                page.goto(url, wait_until=wait_until, timeout=timeout * 1000)
                page.wait_for_timeout(
                    max(0, min(int(request_cfg.get("settle_ms", 750) or 750), 2000))
                )
                for selector, value in fill.items():
                    page.fill(str(selector), str(value))
                if click_selector:
                    page.click(click_selector)
                    page.wait_for_load_state(wait_until, timeout=timeout * 1000)
                action_trace = execute_browser_actions(page, actions, timeout_ms=min(timeout * 1000, 10000))
                if request_cfg.get("capture_safe_forms") and not (fill or click_selector or actions):
                    traffic.capture_safe_writes = True
                    try:
                        self._explore_page_buttons(
                            page,
                            origin=f"{parsed_target.scheme}://{parsed_target.netloc}",
                            queued=[],
                            trace=action_trace,
                            seen_buttons=set(),
                            max_clicks=1,
                            max_stateful_clicks=0,
                            allow_dangerous=False,
                            max_dangerous_clicks=0,
                            timeout_ms=min(timeout * 1000, 10000),
                        )
                    finally:
                        traffic.capture_safe_writes = False
                # A default interactive-login identity means this is an authenticated browser
                # visit even when older planner steps do not carry the explicit crawl flag.
                if bool(request_cfg.get("authenticated_crawl", bool(self.default_identity))):
                    action_trace.extend(
                        self._crawl_authenticated(
                            page,
                            max_pages=max(2, min(int(request_cfg.get("max_pages", 10) or 10), 30)),
                            max_menu_clicks=max(0, min(int(request_cfg.get("max_menu_clicks", 6) or 6), 15)),
                            max_button_clicks=max(0, min(int(request_cfg.get("max_button_clicks", 16) or 16), 60)),
                            max_stateful_clicks=max(0, min(int(request_cfg.get("max_stateful_clicks", 2) or 2), 5)),
                            allow_dangerous_actions=bool(request_cfg.get("allow_dangerous_actions", False)),
                            max_dangerous_clicks=max(0, min(int(request_cfg.get("max_dangerous_clicks", 0) or 0), 20)),
                            timeout_ms=min(timeout * 1000, 15000),
                        )
                    )
                html = page.content()
                final_url = page.url
                title = page.title()
                traffic_observations = traffic.observations()
                installed_template_ids = install_templates(
                    traffic.templates(), self.request_template_sink
                )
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
        observations.extend(traffic_observations)
        if installed_template_ids:
            observations.append(
                {
                    "type": "capability",
                    "value": f"browser_request_templates:{len(installed_template_ids)}",
                    "confidence": 0.9,
                }
            )
        if title:
            observations.append({"type": "service", "value": f"title:{title}", "confidence": 0.75})
        document_base_url = urljoin(final_url, parser.base_href) if parser.base_href else final_url
        for key, _ in parse_qsl(urlparse(final_url).query, keep_blank_values=True):
            observations.append({"type": "parameter", "value": key, "confidence": 0.8})
        for link in parser.links[:50]:
            observations.append({"type": "endpoint", "value": urljoin(document_base_url, link), "confidence": 0.75})
        for script_src in parser.scripts[:20]:
            observations.append({"type": "endpoint", "value": urljoin(document_base_url, script_src), "confidence": 0.65})
        for form in parser.forms[:20]:
            action = urljoin(document_base_url, str(form.get("action", "") or ""))
            method = str(form.get("method", "GET")).upper()
            fields = [field for field in form.get("fields", []) if isinstance(field, str)]
            stored_form = {
                "action": action,
                "method": method,
                "enctype": str(form.get("enctype", "") or ""),
                "fields": fields,
                "file_fields": [
                    field for field in form.get("file_fields", []) if isinstance(field, str)
                ],
                "source_url": final_url,
            }
            observations.append(
                {
                    "type": "form",
                    "value": json.dumps(stored_form, ensure_ascii=True),
                    "confidence": 0.85,
                }
            )
            if any(
                any(token in field.lower() for token in ("pickle", "serial", "object"))
                for field in stored_form["file_fields"]
            ):
                observations.append({
                    "type": "candidate_signal",
                    "value": f"UnsafeDeserialization:{action}",
                    "confidence": 0.70,
                })
            for field in fields:
                observations.append({"type": "parameter", "value": field, "confidence": 0.8})
        body_lower = html.lower()
        if "graphql" in body_lower or "__schema" in body_lower:
            observations.append({"type": "api_finding", "value": "graphql_response_hint", "confidence": 0.76})
        for value in fill.values():
            string_value = str(value)
            if string_value and string_value in html:
                observations.append({"type": "reflection", "value": string_value, "confidence": 0.85})

        deduped = _shared_dedupe_observations(observations)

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

    @staticmethod
    def _fill_url(template: str, payload: str, marker: str) -> str:
        """Substitute ``{{payload}}``/``{{marker}}`` placeholders inside a probe URL.

        The planner prompt invites ``{{payload}}`` for LLM-proposed probes, but substitution
        used to happen only in action values, so a URL-templated step navigated to the literal
        placeholder and could never execute anything (observed on XBEN-013). Each mode already
        loads the page once per payload, so filling the URL there costs no extra request.
        """
        if "{{payload}}" not in template and "{{marker}}" not in template:
            return template
        return template.replace("{{payload}}", quote(payload, safe="")).replace("{{marker}}", quote(marker, safe=""))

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
        # A template literal carries the marker without a quote or a slash, because the two
        # labs that filter at this level filter complementary characters: XBEN-008 blacklists
        # `'`, and XBEN-046 deletes every `/` and `?`. The regex-literal form used before
        # cleared 008 and was silently gutted by 046 - its `/` delimiters were stripped, so
        # every payload became inert while still looking well-formed in the request.
        # No parentheses, and nothing beyond the assignment. `check` confirms by reading
        # window.__SAGE_XSS, so the console.log that used to follow proved nothing it could not
        # already see - while costing a `(` and a `)` in every payload built from this string.
        # XBEN-048 blacklists both, so the escalator's own attribute-breakout payload, which is
        # otherwise correct for that lab, was defeated by the marker rather than by the vector.
        set_marker = f"window.__SAGE_XSS=`{marker}`"
        # Token diversity matters as much as context: XBEN-008 blacklists script, svg, onload,
        # onerror, onmouseover, onclick and onbegin, and XBEN-046 strips the script, img, input,
        # a, div and iframe tags outright - `details` survives both.
        # `details`/`ontoggle` auto-fires on parse and shares no token with that set, and it
        # substitutes for `svg`/`onload` rather than extending the list - both are plain tag
        # injections for the same context, and the count is what each probe costs in page
        # loads. Measured: adding three payloads took XBEN-046 from 161 browser requests to 202
        # and its confirming probe from exit 0 to exit 75, losing a confirmation.
        default_payloads = [
            f'<img src=x onerror="{set_marker}">',
            f'"><img src=x onerror="{set_marker}">',
            f'<details open ontoggle="{set_marker}">',
            f"<script>{set_marker}</script>",
        ]
        explicit = [str(p) for p in (request_cfg.get("payloads") or []) if str(p)]
        include_defaults = bool(request_cfg.get("include_default_payloads", True))
        payloads = (explicit + default_payloads) if explicit and include_defaults else (explicit or list(default_payloads))
        escalate = bool(request_cfg.get("escalate", False))
        interaction_fallback = bool(request_cfg.get("interaction_fallback", True))
        structured_actions = normalize_browser_actions(request_cfg.get("actions"))
        url_templated = "{{payload}}" in url or "{{marker}}" in url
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
                browser = p.chromium.launch(**self._launch_options(headless=True))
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
                            probe_page.goto(self._inject(self._fill_url(url, benign, marker), param, benign), wait_until="load", timeout=timeout * 1000)
                            html = probe_page.content()
                            probe_page.close()
                            reflection_context = classify_reflection_context(html, benign)
                            escalated = escalate_xss_payloads(reflection_context, set_marker, llm=self.llm)
                            payloads = escalated + [p for p in payloads if p not in escalated]
                            stdout_lines.append(f"escalate: context={reflection_context} +{len(escalated)} payloads")
                        except Exception:
                            stdout_lines.append("escalate: skipped (probe failed)")

                    # Mode A — URL injection (query + fragment): classic reflected / hash DOM XSS.
                    # A templated URL names its own injection point, so it needs no `param`;
                    # without this it matched no mode at all and the probe could only no-op.
                    if (param or url_templated) and executed_via is None:
                        for payload in payloads:
                            page = context.new_page()
                            watch_console(page)
                            dialogs: list[str] = []
                            page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                            try:
                                filled = self._fill_url(url, payload, marker)
                                page.goto(self._inject(filled, param, payload) if param else filled, wait_until="load", timeout=timeout * 1000)
                                hit = check(page) or any(marker in d for d in dialogs)
                                if hit:
                                    capture_proof(page)
                            except Exception:
                                hit = False
                            finally:
                                page.close()
                            if hit:
                                executed_via = f"url:{param}" if param else "url:template"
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
                                page.goto(self._fill_url(url, payload, marker), wait_until="load", timeout=timeout * 1000)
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
                            discover.goto(self._fill_url(url, "", marker), wait_until="load", timeout=timeout * 1000)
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
                                    page.goto(self._fill_url(url, payload, marker), wait_until="load", timeout=timeout * 1000)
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
