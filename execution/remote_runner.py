from __future__ import annotations

import os
import shlex
import subprocess
from string import Formatter


class RemoteRunner:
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

    def run(self, step: dict, tool: dict) -> dict:
        remote_host = os.environ.get("SAGE_REMOTE_HOST", "").strip()
        if not remote_host:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "remote runner disabled: set SAGE_REMOTE_HOST",
                "exit_code": 2,
                "runner": "remote",
            }

        remote = tool.get("runners", {}).get("remote", {})
        command = remote.get("command") or tool.get("runners", {}).get("local", {}).get("command")
        if not command:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "no remote command configured",
                "exit_code": 2,
                "runner": "remote",
            }

        args_template = remote.get("args") or tool.get("runners", {}).get("local", {}).get("args", [])
        params = step.get("params", {}) or {}
        context = {"target": step.get("target", ""), **params}
        args = self._render_args(args_template, context)
        timeout = int(step.get("timeout_sec", 60))

        quoted = " ".join([shlex.quote(command), *[shlex.quote(arg) for arg in args]])
        ssh_cmd = ["ssh", remote_host, quoted]

        try:
            proc = subprocess.run(
                ssh_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return {
                "observations": [],
                "stdout": proc.stdout or "",
                "stderr": proc.stderr or "",
                "exit_code": proc.returncode,
                "runner": "remote",
            }
        except FileNotFoundError:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "ssh not found",
                "exit_code": 127,
                "runner": "remote",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "observations": [],
                "stdout": exc.stdout or "",
                "stderr": f"remote timeout after {timeout}s",
                "exit_code": 124,
                "runner": "remote",
            }
