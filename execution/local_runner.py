from __future__ import annotations

import importlib
import inspect
import os
import re
import shlex
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from string import Formatter


@dataclass
class LocalRunner:
    _parser_cache: dict[str, tuple[object, int]] = field(default_factory=dict)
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

    def run(self, step: dict, tool: dict) -> dict:
        local = tool.get("runners", {}).get("local", {})
        command = local.get("command")
        if not command:
            return {"observations": [], "stdout": "", "stderr": "no local runner command configured", "exit_code": 2, "runner": "local"}

        params = step.get("params", {}) or {}
        if step.get("tool") == "agent_shell":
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
        args = self._render_args(local.get("args", []), context)
        timeout = int(step.get("timeout_sec", 60))
        resolved_command = self._resolve_command(command)
        workdir = str(params.get("workdir", "") or "").strip()
        env = os.environ.copy()
        tool_bin = str(self._bin_dir())
        env["PATH"] = tool_bin if not env.get("PATH") else f"{tool_bin}{os.pathsep}{env['PATH']}"
        cwd = None
        if workdir:
            cwd_path = Path(workdir).expanduser().resolve()
            cwd_path.mkdir(parents=True, exist_ok=True)
            cwd = str(cwd_path)

        try:
            proc = subprocess.run(
                [resolved_command, *args],
                capture_output=True,
                text=False,
                timeout=timeout,
                check=False,
                env=env,
                cwd=cwd,
            )
            stdout = self._decode_output(proc.stdout)
            stderr = self._decode_output(proc.stderr)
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
            return {
                "observations": [],
                "stdout": self._decode_output(exc.stdout),
                "stderr": f"timeout after {timeout}s",
                "exit_code": 124,
                "runner": "local",
            }

        parser_path = tool.get("parser")
        if not parser_path:
            return {"observations": [], "stdout": stdout, "stderr": stderr, "exit_code": exit_code, "runner": "local"}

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
            return parsed
        except Exception as exc:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": f"{stderr}\nparser_error: {exc}".strip(),
                "exit_code": exit_code,
                "runner": "local",
            }
