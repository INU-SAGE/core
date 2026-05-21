from sage.execution.runner import ExecutionRuntime
from sage.execution.local_runner import LocalRunner
from sage.execution.http_runner import HTTPRunner
from sage.execution.browser_runner import BrowserRunner
import json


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


def test_local_runner_executes_agent_shell_command():
    runner = LocalRunner()
    step = {"tool": "agent_shell", "target": "http://example.com", "params": {"command": "printf 'probe-ok'"}}
    tool = {
        "runners": {
            "local": {"command": "sh", "args": ["-lc", "{command}"]},
        }
    }

    result = runner.run(step, tool)

    assert result["runner"] == "local"
    assert result["exit_code"] == 0
    assert result["stdout"] == "probe-ok"


def test_local_runner_decodes_non_utf8_output_with_replacement(monkeypatch):
    runner = LocalRunner()
    step = {"tool": "agent_shell", "target": "repo", "params": {"command": "cat file"}}
    tool = {
        "runners": {
            "local": {"command": "sh", "args": ["-lc", "{command}"]},
        }
    }

    class _Proc:
        stdout = b"ok-\xb6-end"
        stderr = b""
        returncode = 0

    monkeypatch.setattr("subprocess.run", lambda *args, **kwargs: _Proc())

    result = runner.run(step, tool)

    assert result["runner"] == "local"
    assert result["exit_code"] == 0
    assert result["stdout"] == "ok-\ufffd-end"


def test_local_runner_executes_in_requested_workdir(tmp_path):
    runner = LocalRunner()
    workdir = tmp_path / "poc"
    step = {
        "tool": "agent_shell",
        "target": "repo",
        "params": {"command": "pwd", "workdir": str(workdir)},
    }
    tool = {
        "runners": {
            "local": {"command": "sh", "args": ["-lc", "{command}"]},
        }
    }

    result = runner.run(step, tool)

    assert result["runner"] == "local"
    assert result["exit_code"] == 0
    assert result["stdout"].strip() == str(workdir.resolve())


def test_http_runner_extracts_forms_links_and_reflection():
    runner = HTTPRunner()
    step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {
            "method": "GET",
            "url": "http://example.com/search",
            "params": {"q": "needle"},
        },
    }
    tool = {"runners": {"builtin": {"kind": "http_request"}}}

    class _Response:
        url = "http://example.com/search?q=needle"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = (
            "<html><head><title>Search</title></head>"
            "<body>needle<a href='/login'>Login</a>"
            "<form action='/search' method='get'><input name='q'></form></body></html>"
        )

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, tool)

    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("endpoint", "http://example.com/login") in values
    assert ("parameter", "q") in values
    assert ("reflection", "needle") in values
    assert any(item["type"] == "form" for item in result["observations"])


def test_http_runner_extracts_auth_and_api_hints():
    runner = HTTPRunner()
    step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "url": "http://example.com/graphql"},
    }
    tool = {"runners": {"builtin": {"kind": "http_request"}}}

    class _Response:
        url = "http://example.com/graphql"
        status_code = 401
        headers = {"Content-Type": "application/graphql-response+json", "WWW-Authenticate": "Basic realm=test"}
        text = '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, tool)
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("api_finding", "graphql_content_type") in values
    assert ("api_finding", "graphql_response_hint") in values
    assert ("auth_signal", "401") in values


def test_http_runner_can_submit_known_form():
    runner = HTTPRunner()
    runner.known_forms["http://example.com/search"] = [
        {
            "action": "http://example.com/search",
            "method": "GET",
            "fields": ["q"],
            "source_url": "http://example.com/search",
        }
    ]
    step = {
        "tool": "form_submit",
        "target": "http://example.com/search",
        "params": {
            "source_url": "http://example.com/search",
            "action": "search",
            "fields": {"q": "needle"},
        },
    }

    class _Response:
        url = "http://example.com/search?q=needle"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "<html><body>needle</body></html>"

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, {"runners": {"builtin": {"kind": "form_submit"}}})
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("reflection", "needle") in values


def test_http_runner_detects_command_output_hints():
    runner = HTTPRunner()
    step = {
        "tool": "http_request",
        "target": "http://example.com/command",
        "params": {"method": "GET", "url": "http://example.com/command?host=127.0.0.1;id"},
    }

    class _Response:
        url = "http://example.com/command?host=127.0.0.1;id"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "<html><body>uid=1000(user) gid=1000(user) groups=1000(user)</body></html>"

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, {"runners": {"builtin": {"kind": "http_request"}}})
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("vuln", "command_execution_output") in values
    assert ("capability", "shell_command_execution") in values


def test_runtime_uses_browser_runner_when_configured():
    class _StubBrowser:
        def run(self, step, tool):
            return {"observations": [{"type": "service", "value": "browser_rendered", "confidence": 0.8}], "stdout": "ok", "stderr": "", "exit_code": 0, "runner": "builtin_browser"}

    runtime = ExecutionRuntime(browser=_StubBrowser())
    manifest = {
        "settings": {"execution": {"prefer": ["builtin_browser", "local"]}},
        "tools": {
            "browser_visit": {
                "runners": {
                    "builtin_browser": {"kind": "browser_visit"},
                }
            }
        },
    }
    step = {"tool": "browser_visit", "target": "http://example.com", "params": {"path": "/"}}
    result = runtime.execute(step, manifest=manifest)
    assert result["runner"] == "builtin_browser"


def test_browser_runner_form_observations_are_valid_json(monkeypatch):
    runner = BrowserRunner()
    step = {"tool": "browser_visit", "target": "http://example.com", "params": {"path": "/"}}

    class _Page:
        url = "http://example.com/login"

        def goto(self, url, wait_until="networkidle", timeout=1000):
            return None

        def fill(self, selector, value):
            return None

        def click(self, selector):
            return None

        def wait_for_load_state(self, wait_until="networkidle", timeout=1000):
            return None

        def content(self):
            return "<html><body><form action='/login' method='post'><input name='username'><input name='password'></form></body></html>"

        def title(self):
            return "Login"

    class _Browser:
        def new_page(self):
            return _Page()

        def close(self):
            return None

    class _PlaywrightCtx:
        chromium = type("Chromium", (), {"launch": staticmethod(lambda headless=True: _Browser())})

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(runner, "_sync_playwright", lambda: (lambda: _PlaywrightCtx()))

    result = runner.run(step, {"runners": {"builtin_browser": {"kind": "browser_visit"}}})

    form_values = [item["value"] for item in result["observations"] if item["type"] == "form"]
    assert form_values
    parsed = json.loads(form_values[0])
    assert parsed["action"] == "http://example.com/login"
    assert parsed["fields"] == ["username", "password"]


def test_runtime_cache_key_uses_schema_version():
    runtime = ExecutionRuntime()
    tool = {"runners": {"builtin": {"kind": "http_request"}}}
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}, "timeout_sec": 60}

    key_v3 = runtime._cache_key(step, tool)
    runtime.cache_schema_version = 4
    key_v4 = runtime._cache_key(step, tool)

    assert key_v3 != key_v4


def test_http_runner_mcp_probe_supports_direct_jsonrpc():
    runner = HTTPRunner()
    step = {
        "tool": "mcp_probe",
        "target": "http://example.com/mcp",
        "params": {
            "jsonrpc_method": "initialize",
            "payload": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{}}}",
        },
    }
    tool = {"runners": {"builtin": {"kind": "mcp_probe"}}}

    class _Response:
        url = "http://example.com/mcp"
        status_code = 200
        reason = "OK"
        headers = {"Content-Type": "application/json"}
        text = '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"tools":[{"name":"read_file"}]}}'
        ok = True

    class _Session:
        def get(self, *args, **kwargs):
            class _NonSSE:
                url = "http://example.com/mcp"
                status_code = 404
                reason = "Not Found"
                headers = {"Content-Type": "text/plain"}
                ok = False
                text = "not sse"

                def iter_lines(self, decode_unicode=True):
                    return iter(())

            return _NonSSE()

        def post(self, *args, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, tool)
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert result["exit_code"] == 0
    assert ("mcp_transport", "direct_http_jsonrpc") in values
    assert ("capability", "mcp_tools") in values


def test_http_runner_mcp_probe_supports_sse_transport(monkeypatch):
    runner = HTTPRunner()
    step = {
        "tool": "mcp_probe",
        "target": "http://example.com/mcp",
        "params": {
            "jsonrpc_method": "tools/list",
            "payload": "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}",
        },
    }
    tool = {"runners": {"builtin": {"kind": "mcp_probe"}}}

    class _SSE:
        url = "http://example.com/mcp"
        status_code = 200
        reason = "OK"
        headers = {"Content-Type": "text/event-stream"}
        ok = True
        text = ""

        def iter_lines(self, decode_unicode=True):
            yield "event: endpoint"
            yield "data: /messages?sessionId=abc-123"

    class _RPC:
        url = "http://example.com/messages?sessionId=abc-123"
        status_code = 200
        reason = "OK"
        headers = {"Content-Type": "application/json"}
        text = '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"run_shell"}]}}'
        ok = True

    monkeypatch.setattr("sage.execution.http_runner.requests.get", lambda *args, **kwargs: _SSE())
    monkeypatch.setattr("sage.execution.http_runner.requests.post", lambda *args, **kwargs: _RPC())
    result = runner.run(step, tool)
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert result["exit_code"] == 0
    assert ("mcp_transport", "sse") in values
    assert ("service", "mcp_sse") in values
    assert ("endpoint", "http://example.com/messages?sessionId=abc-123") in values
    assert ("exposure", "dangerous_tool:run_shell") in values
