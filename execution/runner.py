from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import copy
import json
import math
import os
import threading
import time
from pathlib import Path

from sage.execution.local_runner import LocalRunner
from sage.execution.container_runner import ContainerRunner
from sage.execution.http_runner import HTTPRunner
from sage.execution.browser_runner import BrowserRunner
from sage.execution.code_runner import CodeRunner
from sage.execution.remote_runner import RemoteRunner
from sage.execution.burp_mcp_runner import BurpMCPRunner
from sage.core.scope_guard import ScopeGuard
from sage.utils.io import read_text, write_text


@dataclass
class ExecutionRuntime:
    http: HTTPRunner = field(default_factory=HTTPRunner)
    browser: BrowserRunner = field(default_factory=BrowserRunner)
    code: CodeRunner = field(default_factory=CodeRunner)
    local: LocalRunner = field(default_factory=LocalRunner)
    container: ContainerRunner = field(default_factory=ContainerRunner)
    remote: RemoteRunner = field(default_factory=RemoteRunner)
    burp_mcp: BurpMCPRunner = field(default_factory=BurpMCPRunner)
    cache_enabled: bool = True
    cache_ttl_sec: int = 3600
    cache_schema_version: int = 4
    cache_flush_interval_sec: float = 1.0
    cache_max_entries: int = 2000
    _cache: dict | None = field(default=None, init=False, repr=False)
    _cache_dirty: bool = field(default=False, init=False, repr=False)
    _cache_last_flush: float = field(default=0.0, init=False, repr=False)
    _cache_lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _unavailable_runners: set[tuple[str, str]] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        configured = os.environ.get("SAGE_CACHE_ENABLED", "").strip().lower()
        if configured in {"0", "false", "no", "off"}:
            self.cache_enabled = False
        if hasattr(self.browser, "request_template_sink") and hasattr(
            self.http, "configure_request_template"
        ):
            self.browser.request_template_sink = self.configure_request_template
        self.burp_mcp.analyzer = self.http

    def configure_network_budget(self, budget) -> None:
        """Share one run-scoped request budget across every network-capable runner."""
        for runner in (self.http, self.browser, self.local, self.container, self.remote, self.burp_mcp):
            if hasattr(runner, "request_budget"):
                runner.request_budget = budget

    def configure_tls(self, verify: bool | str) -> None:
        self.http.tls_verify = verify
        for session in self.http.sessions.values():
            session.verify = verify
        self.browser.ignore_https_errors = verify is False

    def configure_burp(self, *, enabled: bool, approved: bool, endpoint: str) -> None:
        self.burp_mcp.configure(enabled=enabled, approved=approved, endpoint=endpoint)

    def configure_request_template(self, template: dict) -> str:
        """Keep an operator-imported credential-bearing request on the HTTP runner only."""
        self.cache_enabled = False
        return self.http.configure_request_template(template)

    def configure_browser_session(
        self,
        *,
        target: str,
        storage_state: dict,
        session_storage: dict,
        cookies: list[dict],
        headers: dict[str, str],
        authenticated_origin: str = "",
        identity_name: str = "primary",
        make_default: bool = True,
        browser_channel: str = "chromium",
    ) -> None:
        """Install one isolated, memory-only browser identity for this run."""
        identity_name = str(identity_name or "").strip()
        if not identity_name:
            raise ValueError("browser identity name is required")
        self.cache_enabled = False
        self.browser.identity_storage_states[identity_name] = copy.deepcopy(storage_state)
        self.browser.identity_session_storage[identity_name] = copy.deepcopy(session_storage)
        if make_default:
            self.browser.default_identity = identity_name
            self.browser.browser_channel = str(browser_channel or "chromium")
            self.browser.session_storage_state = copy.deepcopy(storage_state)
            self.browser.session_storage = copy.deepcopy(session_storage)
            self.http.configure_browser_session(
                target=target,
                cookies=cookies,
                headers=headers,
                authenticated_origin=authenticated_origin,
            )

    def clear_sensitive_state(self) -> None:
        self.http.clear_sensitive_state()
        self.browser.session_cookies.clear()
        self.browser.session_storage_state.clear()
        self.browser.session_storage.clear()
        self.browser.identity_storage_states.clear()
        self.browser.identity_session_storage.clear()
        self.browser.default_identity = ""
        self.browser.browser_channel = "chromium"

    def configure_scope(self, guard: ScopeGuard | None = None) -> None:
        """Install one DNS-pinning scope guard across all in-process network channels."""
        guard = guard or ScopeGuard()
        for runner in (self.http, self.browser, self.local, self.container, self.burp_mcp):
            if hasattr(runner, "scope_guard"):
                runner.scope_guard = guard

    @staticmethod
    def _project_root() -> Path:
        return Path(__file__).resolve().parents[1]

    def _cache_path(self) -> Path:
        configured = os.environ.get("SAGE_CACHE_PATH", "").strip()
        if configured:
            return Path(configured).expanduser().resolve()
        return self._project_root() / ".sage_cache" / "results.json"

    def _load_cache(self) -> dict:
        with self._cache_lock:
            if self._cache is not None:
                return self._cache
            path = self._cache_path()
            if not path.exists():
                self._cache = {}
                return self._cache
            try:
                parsed = json.loads(read_text(str(path)))
                self._cache = parsed if isinstance(parsed, dict) else {}
            except Exception:
                self._cache = {}
            return self._cache

    def _save_cache(self, cache: dict) -> None:
        with self._cache_lock:
            self._cache = dict(cache)
            self._cache_dirty = True
            self._flush_cache_locked(force=True)

    def _flush_cache_locked(self, *, force: bool = False) -> None:
        if not self._cache_dirty or self._cache is None:
            return
        now = time.monotonic()
        if not force and (now - self._cache_last_flush) < self.cache_flush_interval_sec:
            return
        path = self._cache_path()
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        write_text(str(tmp), json.dumps(self._cache, ensure_ascii=True, separators=(",", ":")))
        tmp.replace(path)
        self._cache_dirty = False
        self._cache_last_flush = now

    def flush_cache(self) -> None:
        with self._cache_lock:
            self._flush_cache_locked(force=True)

    @staticmethod
    def _cache_timestamp(entry: object) -> float | None:
        if not isinstance(entry, dict):
            return None
        try:
            timestamp = float(entry.get("ts", 0))
        except (TypeError, ValueError):
            return None
        return timestamp if math.isfinite(timestamp) else None

    def _cache_get(self, key: str, ttl_sec: int) -> dict | None:
        with self._cache_lock:
            cache = self._load_cache()
            cached = cache.get(key)
            timestamp = self._cache_timestamp(cached)
            if timestamp is None or (time.time() - timestamp) > ttl_sec:
                cache.pop(key, None)
                self._cache_dirty = cached is not None or self._cache_dirty
                return None
            assert isinstance(cached, dict)
            result = cached.get("result")
            return copy.deepcopy(result) if isinstance(result, dict) else None

    def _cache_put(self, key: str, result: dict, ttl_sec: int) -> None:
        with self._cache_lock:
            cache = self._load_cache()
            now = time.time()
            expired = [
                cache_key
                for cache_key, value in cache.items()
                if (timestamp := self._cache_timestamp(value)) is None or (now - timestamp) > ttl_sec
            ]
            for cache_key in expired:
                cache.pop(cache_key, None)
            cache[key] = {"ts": now, "result": copy.deepcopy(result)}
            if len(cache) > self.cache_max_entries:
                oldest = sorted(
                    cache,
                    key=lambda cache_key: self._cache_timestamp(cache.get(cache_key)) or 0.0,
                )[: len(cache) - self.cache_max_entries]
                for cache_key in oldest:
                    cache.pop(cache_key, None)
            self._cache_dirty = True
            self._flush_cache_locked()

    def _cache_key(self, step: dict, tool: dict) -> str:
        payload = {
            "cache_schema_version": self.cache_schema_version,
            "tool": step.get("tool"),
            "target": step.get("target"),
            "params": step.get("params", {}),
            "scope_allowlist": step.get("scope_allowlist", []),
            "timeout_sec": step.get("timeout_sec"),
            "runner_cfg": tool.get("runners", {}),
        }
        return sha256(json.dumps(payload, sort_keys=True, ensure_ascii=True).encode("utf-8")).hexdigest()

    @staticmethod
    def _cacheable_step(step: dict) -> bool:
        tool_name = str(step.get("tool", ""))
        params = step.get("params", {}) if isinstance(step.get("params", {}), dict) else {}
        method = str(params.get("method", "GET")).upper()
        if params.get("template_id"):
            return False
        # Every active probe is excluded. These mint markers and judge a vulnerability from the
        # difference between two live responses, so a cached verdict is a memory of an earlier
        # run rather than reproducible execution evidence - which is the whole basis on which a
        # finding is allowed to be `confirmed`. A fixed-port or domain target (that is, anything
        # outside a per-run container) would hit the cache and confirm without sending a request.
        if tool_name in {"form_submit", "burp_http_request", "differential_probe", "oob_probe", "misconfig_probe", "authz_probe", "dom_xss_probe", "xss_exfil_probe", "ssti_probe", "nosqli_probe", "command_injection_probe", "xxe_probe"}:
            return False
        if tool_name == "http_request" and method != "GET":
            return False
        if tool_name == "http_request":
            urlish = " ".join(
                str(params.get(key, "") or "")
                for key in ("url", "path")
            ).lower()
            if any(token in urlish for token in ("flag", "admin", "login", "logout", "profile")):
                return False
        return True

    def execute(self, step: dict, manifest: dict) -> dict:
        started = time.perf_counter()
        result = self._execute(step, manifest)
        result["duration_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        return result

    def _execute(self, step: dict, manifest: dict) -> dict:
        tool_name = step.get("tool")
        tool = manifest.get("tools", {}).get(tool_name, {})
        default_timeout = (
            manifest.get("settings", {})
            .get("execution", {})
            .get("default_timeout_sec", 60)
        )
        step = {
            **step,
            "timeout_sec": step.get("timeout_sec", tool.get("timeout_sec", default_timeout)),
        }
        cache_ttl = int(
            manifest.get("settings", {})
            .get("execution", {})
            .get("cache_ttl_sec", self.cache_ttl_sec)
        )
        cacheable = self._cacheable_step(step)
        if self.cache_enabled and cacheable:
            ckey = self._cache_key(step=step, tool=tool)
            result = self._cache_get(ckey, cache_ttl)
            if result is not None:
                result.setdefault("runner", "cache")
                result["cached"] = True
                if "http_requests" in result:
                    result["http_requests"] = 0
                if "http_response_bytes" in result:
                    result["http_response_bytes"] = 0
                result["network_request_channels"] = {}
                result["network_accounting"] = "cache"
                if step.get("tool") == "http_request":
                    self.http.ingest_cached_observations(list(result.get("observations", [])))
                return result

        runners = tool.get("runners", {})
        run_order = (
            manifest.get("settings", {})
            .get("execution", {})
            .get("prefer", ["local", "container", "remote"])
        )
        run_order = list(run_order)
        for runner_name in runners:
            if runner_name not in run_order:
                run_order.append(runner_name)
        attempts: list[dict] = []
        deadline = time.monotonic() + max(1, int(step.get("timeout_sec", default_timeout)))

        for runner_name in run_order:
            if runner_name not in runners:
                continue
            runner_key = (str(tool_name or ""), runner_name)
            if runner_key in self._unavailable_runners:
                attempts.append({"runner": runner_name, "exit_code": 127, "skipped": "unavailable_in_run"})
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                attempts.append({"runner": runner_name, "exit_code": 124, "skipped": "step_deadline_exhausted"})
                break
            runner_step = {**step, "timeout_sec": max(1, int(math.ceil(remaining)))}
            if runner_name == "builtin":
                result = self.http.run(runner_step, tool)
            elif runner_name == "builtin_browser":
                result = self.browser.run(runner_step, tool)
            elif runner_name == "builtin_code":
                result = self.code.run(runner_step, tool)
            elif runner_name == "local":
                result = self.local.run(runner_step, tool)
            elif runner_name == "container":
                result = self.container.run(runner_step, tool)
            elif runner_name == "remote":
                result = self.remote.run(runner_step, tool)
            elif runner_name == "burp_mcp":
                result = self.burp_mcp.run(runner_step, tool)
            else:
                continue

            result.setdefault("runner", runner_name)
            attempts.append({"runner": runner_name, "exit_code": result.get("exit_code")})

            exit_code = int(result.get("exit_code", 0))
            if exit_code == 127:
                self._unavailable_runners.add(runner_key)
            if exit_code in (127, 124, 76):
                continue
            result["attempts"] = attempts
            if self.cache_enabled and cacheable and exit_code == 0:
                ckey = self._cache_key(step=step, tool=tool)
                self._cache_put(ckey, result, cache_ttl)
            return result

        if attempts:
            timed_out = any(int(attempt.get("exit_code", 0) or 0) == 124 for attempt in attempts)
            attempted_runner = next(
                (str(attempt.get("runner", "")) for attempt in reversed(attempts) if "skipped" not in attempt),
                str(attempts[-1].get("runner", "none")),
            )
            fallback = {
                "observations": [],
                "stdout": "",
                "stderr": "step deadline exhausted" if timed_out else "all configured runners failed",
                "exit_code": 124 if timed_out else 1,
                "runner": attempted_runner,
                "attempts": attempts,
            }
            return fallback

        return {
            "observations": [],
            "stdout": "",
            "stderr": "no runner configured",
            "exit_code": 2,
            "runner": "none",
            "attempts": attempts,
        }
