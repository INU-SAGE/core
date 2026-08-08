from __future__ import annotations

import importlib
import inspect
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from dataclasses import dataclass, field
from string import Formatter
from typing import Any
from urllib.parse import urlparse

from sage.core.budget import HTTPRequestBudget
from sage.core.scope_guard import ScopeGuard
from sage.execution.counting_proxy import CountingHTTPProxy, proxied_loopback_target
from sage.execution.egress import EgressEnforcementUnavailable, LocalEgressSandbox, egress_mode


def _max_output_bytes_from_env() -> int:
    try:
        return max(16_384, int(os.environ.get("SAGE_MAX_TOOL_OUTPUT_BYTES", "2000000")))
    except ValueError:
        return 2_000_000


@dataclass
class LocalRunner:
    request_budget: HTTPRequestBudget | None = None
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    _parser_cache: dict[str, tuple[object, int]] = field(default_factory=dict)
    max_output_bytes: int = field(default_factory=_max_output_bytes_from_env)
    _blocked_agent_shell_commands: set[str] = field(
        default_factory=lambda: {
            "rm",
            "mv",
            "chmod",
            "chown",
            "sudo",
            "su",
            "kill",
            "pkill",
            "killall",
            "dd",
            "mkfs",
            "mount",
            "umount",
            "ssh",
            "scp",
            "sftp",
            "nc",
            "ncat",
            "netcat",
            "telnet",
        },
        init=False,
        repr=False,
    )

    @staticmethod
    def _decode_output(value) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    def _read_capped_output(self, stream, fallback=None) -> tuple[str, bool]:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(0)
        raw = stream.read(self.max_output_bytes)
        if not raw and fallback is not None:
            raw = fallback if isinstance(fallback, bytes) else str(fallback).encode("utf-8", errors="replace")
            size = len(raw)
            raw = raw[: self.max_output_bytes]
        truncated = size > self.max_output_bytes
        text = self._decode_output(raw)
        if truncated:
            text += "\n[SAGE tool output truncated]"
        return text, truncated

    @staticmethod
    def _bin_dir() -> Path:
        return Path(__file__).resolve().parents[1] / ".tools" / "bin"

    @staticmethod
    def _render_args(args: list[str], context: dict) -> list[str]:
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

    def _load_parser(self, parser_path: str):
        cached = self._parser_cache.get(parser_path)
        if cached is not None:
            return cached
        try:
            module = importlib.import_module(f"sage.{parser_path}")
        except ModuleNotFoundError:
            module = importlib.import_module(parser_path)
        parser = getattr(module, "parse")
        arity = len(inspect.signature(parser).parameters)
        self._parser_cache[parser_path] = (parser, arity)
        return parser, arity

    def _resolve_command(self, command: str) -> str:
        bin_path = self._bin_dir() / command
        if bin_path.exists():
            return str(bin_path)
        return command

    def _agent_shell_policy_error(self, command: str) -> str:
        text = str(command or "").strip()
        if not text:
            return "agent_shell command is empty"
        lowered = text.lower()
        if re.search(r"\b(?:curl|wget)\b[\s\S]*\|\s*(?:sh|bash|zsh|python|python3|perl)\b", lowered):
            return "agent_shell blocked pipe-to-interpreter command"
        if re.search(r"(?:^|\s)[<>]{1,2}\s*/(?:etc|bin|sbin|usr|var|System|Library)\b", text):
            return "agent_shell blocked write/read redirection to system path"

        for segment in re.split(r"(?:;|&&|\|\||\||\n)", text):
            segment = segment.strip()
            if not segment:
                continue
            try:
                tokens = shlex.split(segment)
            except ValueError:
                return "agent_shell command could not be parsed safely"
            if not tokens:
                continue
            executable = Path(tokens[0]).name
            if executable in self._blocked_agent_shell_commands:
                return f"agent_shell blocked command: {executable}"
            if executable == "git" and len(tokens) > 1 and tokens[1] in {"reset", "checkout", "clean", "restore", "switch", "push"}:
                return f"agent_shell blocked git subcommand: {tokens[1]}"
            for idx, token in enumerate(tokens[:-1]):
                if token == "-exec" and Path(tokens[idx + 1]).name in self._blocked_agent_shell_commands:
                    return f"agent_shell blocked find -exec command: {Path(tokens[idx + 1]).name}"
        return ""

    @staticmethod
    def _network_target(step: dict) -> bool:
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        return target.startswith(("http://", "https://")) or str(params.get("url", "")).startswith(("http://", "https://"))

    def _traffic_context(self, timeout: int) -> dict[str, Any]:
        budget = self.request_budget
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

    def run(self, step: dict, tool: dict) -> dict:
        local_config = tool.get("runners", {}).get("local", {})
        network_access = str(local_config.get("network_access", "") or "").lower()
        needs_controls = self._network_target(step) or network_access in {
            "http",
            "raw",
            "unrestricted",
        }
        if self.request_budget is None or not needs_controls:
            return self._run(step, tool)
        if network_access == "raw" and egress_mode() == "strict":
            return {
                "observations": [],
                "stdout": "",
                "stderr": "raw network tool blocked: no request-exact scoped egress adapter",
                "exit_code": 76,
                "runner": "local",
                "network_accounting": "unavailable",
                "network_egress_enforcement": "unavailable",
            }
        timeout = max(1, int(step.get("timeout_sec", 60)))
        context_overrides: dict[str, str] = {}
        url_rewrites: dict[str, str] = {}
        output_replacements: dict[str, str] = {}
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        raw_url = str(params.get("url", "") or "")
        tls_intercept = bool(
            local_config.get("tls_intercept", False)
            and (target.startswith("https://") or raw_url.startswith("https://"))
        )
        proxied_target, target_rewrites, target_replacements = proxied_loopback_target(
            target,
            include_https=tls_intercept,
        )
        if proxied_target != target:
            context_overrides["target"] = proxied_target
            url_rewrites.update(target_rewrites)
            output_replacements.update(target_replacements)
        proxied_url, param_rewrites, param_replacements = proxied_loopback_target(
            raw_url,
            include_https=tls_intercept,
        )
        if raw_url and proxied_url != raw_url:
            context_overrides["url"] = proxied_url
            url_rewrites.update(param_rewrites)
            output_replacements.update(param_replacements)
        raw_allowlist = step.get("scope_allowlist") or []
        if isinstance(raw_allowlist, str):
            raw_allowlist = [raw_allowlist]
        proxy = CountingHTTPProxy(
            budget=self.request_budget,
            channel="external_tool_http",
            allowlist=[str(item) for item in raw_allowlist if str(item)],
            timeout_sec=timeout,
            url_rewrites=url_rewrites,
            enable_tls_intercept=tls_intercept,
            upstream_verify=bool(step.get("tls_verify", True)),
            scope_guard=self.scope_guard,
        )
        try:
            with proxy:
                result = self._run(
                    step,
                    tool,
                    env_overrides=proxy.environment(),
                    context_overrides=context_overrides,
                    output_replacements=output_replacements,
                    egress_sandbox=LocalEgressSandbox(proxy.url),
                )
        except OSError as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"network accounting proxy unavailable: {exc}",
                "exit_code": 75,
                "runner": "local",
                "network_accounting": "unavailable",
            }
        metrics = proxy.result_metrics()
        if int(result.get("exit_code", 1) or 0) == 76:
            metrics["network_accounting"] = "unavailable"
        if int(result.get("exit_code", 1) or 0) == 0 and int(metrics["http_requests"]) == 0:
            metrics["network_accounting"] = "unverified_zero"
            metrics["network_proxy_bypassed"] = True
        result.update(metrics)
        if metrics["budget_exhausted"]:
            result["exit_code"] = 75
            result["stderr"] = "HTTP request budget exhausted in external tool proxy"
        return result

    def _run(
        self,
        step: dict,
        tool: dict,
        *,
        env_overrides: dict[str, str] | None = None,
        context_overrides: dict[str, str] | None = None,
        output_replacements: dict[str, str] | None = None,
        egress_sandbox: LocalEgressSandbox | None = None,
    ) -> dict:
        local = tool.get("runners", {}).get("local", {})
        command = local.get("command")
        if not command:
            return {"observations": [], "stdout": "", "stderr": "no local runner command configured", "exit_code": 2, "runner": "local"}

        params = step.get("params", {}) or {}
        if step.get("tool") == "agent_shell":
            planner_source = str(step.get("planner_source", "") or "").strip().lower()
            if planner_source.startswith("agentic"):
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": "agent_shell blocked for LLM-originated step",
                    "exit_code": 403,
                    "runner": "local",
                }
            policy_error = self._agent_shell_policy_error(str(params.get("command", "")))
            if policy_error:
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": policy_error,
                    "exit_code": 403,
                    "runner": "local",
                }
        context = {"target": step.get("target", ""), **params}
        context.update(context_overrides or {})
        args = self._render_args(local.get("args", []), context)
        if env_overrides and local.get("proxy_args"):
            proxy_url = env_overrides.get("HTTP_PROXY", "")
            parsed_proxy = urlparse(proxy_url)
            proxy_context = {
                **context,
                "proxy_url": proxy_url,
                "proxy_host_port": parsed_proxy.netloc,
            }
            args.extend(self._render_args(local.get("proxy_args", []), proxy_context))
        timeout = int(step.get("timeout_sec", 60))
        if env_overrides and local.get("traffic_args"):
            args.extend(
                self._render_args(
                    local.get("traffic_args", []),
                    {**context, **self._traffic_context(timeout)},
                )
            )
        resolved_command = self._resolve_command(command)
        command_line = [resolved_command, *args]
        egress_enforcement = "not_applicable"
        if egress_sandbox is not None:
            try:
                command_line, egress_enforcement = egress_sandbox.wrap(command_line)
            except EgressEnforcementUnavailable as exc:
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": str(exc),
                    "exit_code": 76,
                    "runner": "local",
                    "network_egress_enforcement": "unavailable",
                }
        workdir = str(params.get("workdir", "") or "").strip()
        env = os.environ.copy()
        env.update(env_overrides or {})
        tool_bin = str(self._bin_dir())
        env["PATH"] = tool_bin if not env.get("PATH") else f"{tool_bin}{os.pathsep}{env['PATH']}"
        if not Path(resolved_command).exists() and shutil.which(resolved_command, path=env.get("PATH")) is None:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"command not found: {resolved_command}",
                "exit_code": 127,
                "runner": "local",
                "network_egress_enforcement": egress_enforcement,
            }
        cwd = None
        if workdir:
            cwd_path = Path(workdir).expanduser().resolve()
            cwd_path.mkdir(parents=True, exist_ok=True)
            cwd = str(cwd_path)

        with tempfile.TemporaryFile() as stdout_stream, tempfile.TemporaryFile() as stderr_stream:
            try:
                proc = subprocess.run(
                    command_line,
                    stdout=stdout_stream,
                    stderr=stderr_stream,
                    text=False,
                    timeout=timeout,
                    check=False,
                    env=env,
                    cwd=cwd,
                )
                stdout, stdout_truncated = self._read_capped_output(stdout_stream, getattr(proc, "stdout", None))
                stderr, stderr_truncated = self._read_capped_output(stderr_stream, getattr(proc, "stderr", None))
                exit_code = proc.returncode
            except FileNotFoundError:
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": f"command not found: {resolved_command}",
                    "exit_code": 127,
                    "runner": "local",
                }
            except subprocess.TimeoutExpired as exc:
                stdout, stdout_truncated = self._read_capped_output(stdout_stream, exc.stdout)
                captured_stderr, stderr_truncated = self._read_capped_output(stderr_stream, exc.stderr)
                stderr = f"timeout after {timeout}s"
                if captured_stderr:
                    stderr = f"{stderr}\n{captured_stderr}"
                return {
                    "observations": [],
                    "stdout": stdout,
                    "stderr": stderr,
                    "exit_code": 124,
                    "runner": "local",
                    "network_egress_enforcement": egress_enforcement,
                    "output_truncated": stdout_truncated or stderr_truncated,
                }

        output_truncated = stdout_truncated or stderr_truncated
        for proxied_value, original_value in (output_replacements or {}).items():
            stdout = stdout.replace(proxied_value, original_value)
            stderr = stderr.replace(proxied_value, original_value)

        parser_path = tool.get("parser")
        if not parser_path:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": exit_code,
                "runner": "local",
                "network_egress_enforcement": egress_enforcement,
                "output_truncated": output_truncated,
            }

        try:
            parser, parser_arity = self._load_parser(parser_path)
            if parser_arity >= 3:
                parsed = parser(stdout, stderr, step) or {}
            else:
                parsed = parser(stdout, stderr) or {}
            parsed.setdefault("observations", [])
            parsed["stdout"] = stdout
            parsed["stderr"] = stderr
            parsed["exit_code"] = exit_code
            parsed["runner"] = "local"
            parsed["network_egress_enforcement"] = egress_enforcement
            parsed["output_truncated"] = output_truncated
            return parsed
        except Exception as exc:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": f"{stderr}\nparser_error: {exc}".strip(),
                "exit_code": exit_code,
                "runner": "local",
                "network_egress_enforcement": egress_enforcement,
                "output_truncated": output_truncated,
            }
