from __future__ import annotations

from dataclasses import dataclass

from sage.execution.local_runner import LocalRunner
from sage.execution.container_runner import ContainerRunner
from sage.execution.remote_runner import RemoteRunner


@dataclass
class ExecutionRuntime:
    local: LocalRunner = LocalRunner()
    container: ContainerRunner = ContainerRunner()
    remote: RemoteRunner = RemoteRunner()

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
        runners = tool.get("runners", {})
        run_order = (
            manifest.get("settings", {})
            .get("execution", {})
            .get("prefer", ["local", "container", "remote"])
        )
        attempts: list[dict] = []

        for runner_name in run_order:
            if runner_name not in runners:
                continue
            if runner_name == "local":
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
            return fallback

        return {
            "observations": [],
            "stdout": "",
            "stderr": "no runner configured",
            "exit_code": 2,
            "runner": "none",
            "attempts": attempts,
        }
