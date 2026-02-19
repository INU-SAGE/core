from __future__ import annotations

import importlib
import subprocess
from string import Formatter

class LocalRunner:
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

    @staticmethod
    def _load_parser(parser_path: str):
        try:
            module = importlib.import_module(f"sage.{parser_path}")
        except ModuleNotFoundError:
            module = importlib.import_module(parser_path)
        return getattr(module, "parse")

    def run(self, step: dict, tool: dict) -> dict:
        local = tool.get("runners", {}).get("local", {})
        command = local.get("command")
        if not command:
            return {"observations": [], "stdout": "", "stderr": "no local runner command configured", "exit_code": 2, "runner": "local"}

        params = step.get("params", {}) or {}
        context = {"target": step.get("target", ""), **params}
        args = self._render_args(local.get("args", []), context)
        timeout = int(step.get("timeout_sec", 60))

        try:
            proc = subprocess.run(
                [command, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            exit_code = proc.returncode
        except FileNotFoundError:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"command not found: {command}",
                "exit_code": 127,
                "runner": "local",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "observations": [],
                "stdout": (exc.stdout or ""),
                "stderr": f"timeout after {timeout}s",
                "exit_code": 124,
                "runner": "local",
            }

        parser_path = tool.get("parser")
        if not parser_path:
            return {"observations": [], "stdout": stdout, "stderr": stderr, "exit_code": exit_code, "runner": "local"}

        try:
            parser = self._load_parser(parser_path)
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
