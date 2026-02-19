from sage.execution.runner import ExecutionRuntime


class _StubLocal:
    def run(self, step, tool):
        return {"observations": [], "stdout": "", "stderr": "not found", "exit_code": 127, "runner": "local"}


class _StubContainer:
    def run(self, step, tool):
        return {"observations": [{"type": "service", "value": "nginx", "confidence": 0.7}], "stdout": "ok", "stderr": "", "exit_code": 0, "runner": "container"}


class _StubRemote:
    def run(self, step, tool):
        return {"observations": [], "stdout": "", "stderr": "", "exit_code": 0, "runner": "remote"}


def test_runtime_fallbacks_to_container_after_local_not_found():
    runtime = ExecutionRuntime(local=_StubLocal(), container=_StubContainer(), remote=_StubRemote())
    manifest = {
        "settings": {"execution": {"prefer": ["local", "container", "remote"]}},
        "tools": {
            "httpx": {
                "runners": {
                    "local": {"command": "httpx", "args": ["-u", "{target}"]},
                    "container": {"image": "projectdiscovery/httpx:latest", "command": "httpx", "args": ["-u", "{target}"]},
                }
            }
        },
    }
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = runtime.execute(step, manifest=manifest)
    assert result["runner"] == "container"
    assert len(result["attempts"]) == 2
