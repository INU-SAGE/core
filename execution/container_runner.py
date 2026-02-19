from __future__ import annotations

import importlib
import subprocess
from string import Formatter


class ContainerRunner:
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
        container = tool.get("runners", {}).get("container", {})
        image = container.get("image")
        command = container.get("command")
        if not image or not command:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "no container runner configured",
                "exit_code": 2,
                "runner": "container",
            }

        params = step.get("params", {}) or {}
        context = {"target": step.get("target", ""), **params}
        args = self._render_args(container.get("args", []), context)
        timeout = int(step.get("timeout_sec", 60))

        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network=host",
            image,
            command,
            *args,
        ]

        try:
            proc = subprocess.run(
                docker_cmd,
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
                "stderr": "docker not found",
                "exit_code": 127,
                "runner": "container",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "observations": [],
                "stdout": exc.stdout or "",
                "stderr": f"container timeout after {timeout}s",
                "exit_code": 124,
                "runner": "container",
            }

        parser_path = tool.get("parser")
        if not parser_path:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": exit_code,
                "runner": "container",
            }

        try:
            parser = self._load_parser(parser_path)
            parsed = parser(stdout, stderr) or {}
            parsed.setdefault("observations", [])
            parsed["stdout"] = stdout
            parsed["stderr"] = stderr
            parsed["exit_code"] = exit_code
            parsed["runner"] = "container"
            return parsed
        except Exception as exc:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": f"{stderr}\nparser_error: {exc}".strip(),
                "exit_code": exit_code,
                "runner": "container",
            }
