from sage.execution.runner import ExecutionRuntime
from sage.execution.local_runner import LocalRunner
from sage.execution.http_runner import HTTPRunner
from sage.execution.browser_runner import BrowserRunner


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
