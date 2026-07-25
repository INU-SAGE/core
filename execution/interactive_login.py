"""Visible, user-driven browser login capture.

The operator completes credentials, MFA, CAPTCHA, and SSO in a real Chromium window.
SAGE receives only the resulting browser storage state and keeps it in memory for the
current run. No password fields, page HTML, screenshots, or network bodies are captured.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import re
from typing import Any, Callable
from urllib.parse import urlparse

from sage.core.scope_guard import ScopeGuard


_IDENTITY_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _host_matches_cookie(host: str, cookie_domain: str) -> bool:
    domain = str(cookie_domain or "").strip().lstrip(".").lower()
    host = str(host or "").strip().lower()
    return bool(domain and host and (host == domain or host.endswith("." + domain)))


def validate_identity_name(identity_name: str) -> str:
    normalized = str(identity_name or "").strip()
    if not _IDENTITY_NAME.fullmatch(normalized):
        raise ValueError("login identity must use 1-64 letters, numbers, dot, underscore, or dash")
    return normalized


@dataclass(frozen=True)
class CapturedBrowserSession:
    identity_name: str
    target_origin: str
    storage_state: dict[str, Any] = field(repr=False)
    session_storage: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    http_cookies: list[dict[str, Any]] = field(default_factory=list, repr=False)
    http_headers: dict[str, str] = field(default_factory=dict, repr=False)

    def identity_config(self) -> dict[str, Any]:
        cookies: dict[str, str] = {}
        for cookie in self.http_cookies:
            name = str(cookie.get("name", "") or "")
            if name:
                cookies[name] = str(cookie.get("value", "") or "")
        return {
            "name": self.identity_name,
            "cookies": cookies,
            "headers": dict(self.http_headers),
        }

    def safe_metadata(self) -> dict[str, Any]:
        origins = self.storage_state.get("origins", []) or []
        local_storage_count = sum(
            len(item.get("localStorage", []) or [])
            for item in origins
            if isinstance(item, dict)
        )
        session_storage_count = sum(len(items) for items in self.session_storage.values())
        return {
            "identity": self.identity_name,
            "target_origin": self.target_origin,
            "cookie_count": len(self.http_cookies),
            "local_storage_items": local_storage_count,
            "session_storage_items": session_storage_count,
            "http_authorization_configured": "Authorization" in self.http_headers,
            "persistence": "memory-only",
        }


def captured_session_from_state(
    *,
    target: str,
    identity_name: str,
    storage_state: dict[str, Any],
    session_storage: dict[str, dict[str, str]] | None = None,
    token_key: str = "",
    token_prefix: str = "Bearer",
) -> CapturedBrowserSession:
    identity_name = validate_identity_name(identity_name)
    parsed = urlparse(target if "://" in target else f"https://{target}")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("interactive login target must be an HTTP(S) URL")
    target_origin = f"{parsed.scheme}://{parsed.netloc}"
    state = copy.deepcopy(storage_state if isinstance(storage_state, dict) else {})
    cookies = [
        copy.deepcopy(cookie)
        for cookie in (state.get("cookies", []) or [])
        if isinstance(cookie, dict)
        and cookie.get("name")
        and _host_matches_cookie(parsed.hostname, str(cookie.get("domain", "")))
    ]
    safe_session_storage = {
        str(origin): {str(key): str(value) for key, value in values.items()}
        for origin, values in (session_storage or {}).items()
        if isinstance(values, dict)
    }
    token = ""
    wanted = str(token_key or "").strip()
    if wanted:
        for origin in state.get("origins", []) or []:
            if not isinstance(origin, dict) or str(origin.get("origin", "")) != target_origin:
                continue
            for item in origin.get("localStorage", []) or []:
                if isinstance(item, dict) and str(item.get("name", "")) == wanted:
                    token = str(item.get("value", "") or "")
                    break
        if not token:
            token = str(safe_session_storage.get(target_origin, {}).get(wanted, "") or "")
    headers: dict[str, str] = {}
    if token:
        prefix = str(token_prefix or "Bearer").strip()
        headers["Authorization"] = token if token.lower().startswith("bearer ") or not prefix else f"{prefix} {token}"
    return CapturedBrowserSession(
        identity_name=identity_name,
        target_origin=target_origin,
        storage_state=state,
        session_storage=safe_session_storage,
        http_cookies=cookies,
        http_headers=headers,
    )


@dataclass
class InteractiveLoginCapture:
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    input_fn: Callable[[str], str] = input

    @staticmethod
    def _sync_playwright():
        from playwright.sync_api import sync_playwright

        return sync_playwright

    def capture(
        self,
        *,
        target: str,
        login_url: str = "",
        identity_name: str = "primary",
        auth_scope: list[str] | None = None,
        browser_channel: str = "chromium",
        complete_url: str = "",
        timeout_sec: int = 300,
        ignore_https_errors: bool = False,
        token_key: str = "",
        token_prefix: str = "Bearer",
    ) -> CapturedBrowserSession:
        identity_name = validate_identity_name(identity_name)
        parsed_target = urlparse(target if "://" in target else f"https://{target}")
        if parsed_target.scheme not in {"http", "https"} or not parsed_target.hostname:
            raise ValueError("interactive login target must be an HTTP(S) URL")
        normalized_target = target if "://" in target else f"https://{target}"
        login_url = str(login_url or normalized_target)
        parsed_login = urlparse(login_url)
        if parsed_login.scheme not in {"http", "https"} or not parsed_login.hostname:
            raise ValueError("login URL must be an HTTP(S) URL")
        allowlist = list(dict.fromkeys([parsed_target.hostname, *(auth_scope or [])]))
        if not self.scope_guard.allow(login_url, allowlist):
            raise ValueError("login URL host is outside target/auth scope; add --auth-scope explicitly")
        channel = str(browser_channel or "chromium").lower()
        if channel not in {"chromium", "chrome", "msedge"}:
            raise ValueError("login browser must be chromium, chrome, or msedge")
        timeout_ms = max(1, min(int(timeout_sec), 3600)) * 1000

        with self._sync_playwright()() as playwright:
            launch_options: dict[str, Any] = {"headless": False}
            if channel != "chromium":
                launch_options["channel"] = channel
            browser = playwright.chromium.launch(**launch_options)
            context = browser.new_context(ignore_https_errors=bool(ignore_https_errors))

            def guard_request(route: Any, request: Any) -> None:
                request_url = str(getattr(request, "url", "") or "")
                if not request_url.startswith(("http://", "https://")):
                    route.continue_()
                    return
                decision = self.scope_guard.evaluate(request_url, allowlist)
                if decision.allowed:
                    route.continue_()
                else:
                    route.abort("blockedbyclient")

            context.route("**/*", guard_request)
            page = context.new_page()
            try:
                page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
                if complete_url:
                    page.wait_for_url(str(complete_url), timeout=timeout_ms, wait_until="domcontentloaded")
                else:
                    try:
                        self.input_fn("Login in the Chromium window, return to the target, then press Enter: ")
                    except EOFError as exc:
                        raise RuntimeError("interactive login requires a terminal, or use --login-complete-url") from exc
                final = urlparse(str(getattr(page, "url", "") or ""))
                if final.hostname != parsed_target.hostname:
                    raise RuntimeError("login did not return to the target host")
                storage_state = context.storage_state()
                current_origin = f"{final.scheme}://{final.netloc}"
                captured_session_storage = page.evaluate(
                    "() => Object.fromEntries(Array.from(sessionStorage).map(([key, value]) => [key, value]))"
                )
                session_storage = {
                    current_origin: {
                        str(key): str(value)
                        for key, value in (captured_session_storage or {}).items()
                    }
                }
                return captured_session_from_state(
                    target=str(page.url),
                    identity_name=identity_name,
                    storage_state=storage_state,
                    session_storage=session_storage,
                    token_key=token_key,
                    token_prefix=token_prefix,
                )
            finally:
                context.close()
                browser.close()


def capture_interactive_login(**kwargs: Any) -> CapturedBrowserSession:
    return InteractiveLoginCapture().capture(**kwargs)
