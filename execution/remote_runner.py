from __future__ import annotations

from dataclasses import dataclass
import os
import shlex
import subprocess
from string import Formatter

from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded
from sage.execution.egress import egress_mode


@dataclass
class RemoteRunner:
    request_budget: HTTPRequestBudget | None = None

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
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        network_target = target.startswith(("http://", "https://")) or str(
            params.get("url", "") or ""
        ).startswith(("http://", "https://"))
        metered_remote = False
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

        if self.request_budget is not None and network_target:
            allow_approximate = os.environ.get("SAGE_ALLOW_UNMETERED_REMOTE", "").strip().lower() in {
                "1",
                "true",
                "yes",
                "on",
            }
            if egress_mode() == "strict" or not allow_approximate:
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": (
                        "remote web runner blocked: exact request accounting is unavailable; "
                        "use SAGE_EGRESS_MODE=audit with SAGE_ALLOW_UNMETERED_REMOTE=1 "
                        "to opt into approximate accounting"
                    ),
                    "exit_code": 75,
                    "runner": "remote",
                    "network_accounting": "unavailable",
                }
            try:
                self.request_budget.acquire(channel="external_remote_session")
                metered_remote = True
            except HTTPRequestBudgetExceeded as exc:
                return {
                    "observations": [],
                    "stdout": "",
                    "stderr": str(exc),
                    "exit_code": 75,
                    "runner": "remote",
                    "budget_exhausted": True,
                    "http_requests": 0,
                    "network_accounting": "remote_session_only",
                }

        args_template = remote.get("args") or tool.get("runners", {}).get("local", {}).get("args", [])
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
            result = {
                "observations": [],
                "stdout": proc.stdout or "",
                "stderr": proc.stderr or "",
                "exit_code": proc.returncode,
                "runner": "remote",
            }
            if metered_remote:
                result.update(
                    {
                        "http_requests": 1,
                        "network_request_channels": {"external_remote_session": 1},
                        "network_accounting": "remote_session_only",
                    }
                )
            return result
        except FileNotFoundError:
            result = {
                "observations": [],
                "stdout": "",
                "stderr": "ssh not found",
                "exit_code": 127,
                "runner": "remote",
            }
            if metered_remote:
                result.update(
                    {
                        "http_requests": 1,
                        "network_request_channels": {"external_remote_session": 1},
                        "network_accounting": "remote_session_only",
                    }
                )
            return result
        except subprocess.TimeoutExpired as exc:
            result = {
                "observations": [],
                "stdout": exc.stdout or "",
                "stderr": f"remote timeout after {timeout}s",
                "exit_code": 124,
                "runner": "remote",
            }
            if metered_remote:
                result.update(
                    {
                        "http_requests": 1,
                        "network_request_channels": {"external_remote_session": 1},
                        "network_accounting": "remote_session_only",
                    }
                )
            return result
