from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
import time
from pathlib import Path

from sage.execution.local_runner import LocalRunner
from sage.execution.container_runner import ContainerRunner
from sage.execution.http_runner import HTTPRunner
from sage.execution.browser_runner import BrowserRunner
from sage.execution.code_runner import CodeRunner
from sage.execution.remote_runner import RemoteRunner
from sage.utils.io import read_text, write_text


@dataclass
class ExecutionRuntime:
    http: HTTPRunner = field(default_factory=HTTPRunner)
    browser: BrowserRunner = field(default_factory=BrowserRunner)
    code: CodeRunner = field(default_factory=CodeRunner)
    local: LocalRunner = field(default_factory=LocalRunner)
    container: ContainerRunner = field(default_factory=ContainerRunner)
    remote: RemoteRunner = field(default_factory=RemoteRunner)
    cache_enabled: bool = True
    cache_ttl_sec: int = 3600
    cache_schema_version: int = 4
    _cache: dict | None = field(default=None, init=False, repr=False)

    @staticmethod
    def _project_root() -> Path:
        return Path(__file__).resolve().parents[1]

    def _cache_path(self) -> Path:
        return self._project_root() / ".sage_cache" / "results.json"

    def _load_cache(self) -> dict:
        if self._cache is not None:
            return self._cache
        path = self._cache_path()
        if not path.exists():
            self._cache = {}
            return self._cache
        try:
            self._cache = json.loads(read_text(str(path)))
        except Exception:
            self._cache = {}
        return self._cache

    def _save_cache(self, cache: dict) -> None:
        self._cache = cache
        write_text(str(self._cache_path()), json.dumps(cache, ensure_ascii=True))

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
        if tool_name in {"form_submit", "differential_probe", "oob_probe", "misconfig_probe", "authz_probe", "dom_xss_probe"}:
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
            cache = self._load_cache()
            ckey = self._cache_key(step=step, tool=tool)
            cached = cache.get(ckey)
            now = time.time()
            if cached and (now - float(cached.get("ts", 0))) <= cache_ttl:
                result = dict(cached.get("result", {}))
                result.setdefault("runner", "cache")
                result["cached"] = True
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

        for runner_name in run_order:
            if runner_name not in runners:
                continue
            if runner_name == "builtin":
                result = self.http.run(step, tool)
            elif runner_name == "builtin_browser":
                result = self.browser.run(step, tool)
            elif runner_name == "builtin_code":
                result = self.code.run(step, tool)
            elif runner_name == "local":
                result = self.local.run(step, tool)
            elif runner_name == "container":
                result = self.container.run(step, tool)
            elif runner_name == "remote":
                result = self.remote.run(step, tool)
            else:
                continue

            result.setdefault("runner", runner_name)
            attempts.append({"runner": runner_name, "exit_code": result.get("exit_code")})

            exit_code = int(result.get("exit_code", 0))
            if exit_code in (127, 124):
                continue
            result["attempts"] = attempts
            if self.cache_enabled and cacheable:
                cache = self._load_cache()
                ckey = self._cache_key(step=step, tool=tool)
                cache[ckey] = {"ts": time.time(), "result": result}
                self._save_cache(cache)
            return result

        if attempts:
            fallback = {
                "observations": [],
                "stdout": "",
                "stderr": "all configured runners failed",
                "exit_code": 1,
                "runner": attempts[-1]["runner"],
                "attempts": attempts,
            }
            if self.cache_enabled and cacheable:
                cache = self._load_cache()
                ckey = self._cache_key(step=step, tool=tool)
                cache[ckey] = {"ts": time.time(), "result": fallback}
                self._save_cache(cache)
            return fallback

        return {
            "observations": [],
            "stdout": "",
            "stderr": "no runner configured",
            "exit_code": 2,
            "runner": "none",
            "attempts": attempts,
        }
