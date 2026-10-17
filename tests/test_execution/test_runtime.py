import json

from sage.execution.runner import ExecutionRuntime
from sage.execution.local_runner import LocalRunner
from sage.execution.http_runner import HTTPRunner
from sage.execution.browser_runner import BrowserRunner, _BrowserHTMLParser
from sage.execution._shared import ObservationHTMLParser
import json


def test_javascript_fetch_is_marked_as_browser_request_surface():
    class Response:
        status_code = 200
        url = "http://example.com/"
        text = "<script>fetch('/check', {method: 'POST', body: JSON.stringify({name: 'x'})})</script>"
        headers = {"Content-Type": "text/html"}
        cookies = []

    observations = HTTPRunner()._extract_observations(Response.url, {"method": "GET"}, Response())
    assert {
        "type": "js_api_call", "value": "http://example.com/check",
        "source_url": "http://example.com/", "confidence": 0.8,
    } in observations


class _StubLocal:
    def run(self, step, tool):
        return {"observations": [], "stdout": "", "stderr": "not found", "exit_code": 127, "runner": "local"}


class _StubContainer:
    def run(self, step, tool):
        return {"observations": [{"type": "service", "value": "nginx", "confidence": 0.7}], "stdout": "ok", "stderr": "", "exit_code": 0, "runner": "container"}


class _StubRemote:
    def run(self, step, tool):
        return {"observations": [], "stdout": "", "stderr": "", "exit_code": 0, "runner": "remote"}


class _StubBurp:
    def __init__(self):
        self.analyzer = None
        self.calls = []

    def run(self, step, tool):
        self.calls.append((step, tool))
        return {"observations": [], "stdout": "burp", "stderr": "", "exit_code": 0, "runner": "burp_mcp"}


def test_file_form_retains_upload_type_and_sends_multipart(monkeypatch):
    parser = ObservationHTMLParser()
    parser.feed('<form action="/upload" method="post" enctype="multipart/form-data"><input name="pickle_file" type="file"></form>')
    assert parser.forms[0]["file_fields"] == ["pickle_file"]
    runner = HTTPRunner()
    runner.known_forms["http://example.com/"] = [{**parser.forms[0], "action": "http://example.com/upload"}]
    captured = {}

    def fake_run(step, tool):
        captured.update(step["params"])
        return {"observations": [], "stdout": "", "stderr": "", "exit_code": 0, "runner": "builtin"}

    monkeypatch.setattr(runner, "run", fake_run)
    runner._run_form_submit(
        {"tool": "form_submit", "target": "http://example.com/", "signal_packs": []},
        {"source_url": "http://example.com/", "files": {"pickle_file": "SAGE_INVALID_SERIALIZED_OBJECT"}},
    )
    assert captured["headers"]["Content-Type"].startswith("multipart/form-data; boundary=")
    assert b'SAGE_INVALID_SERIALIZED_OBJECT' in captured["data"]
    assert b'name="pickle_file"' in captured["data"]

    class Response:
        status_code = 200
        url = "http://example.com/"
        text = '<form action="/upload" method="post" enctype="multipart/form-data"><input name="pickle_file" type="file"></form>'
        headers = {"Content-Type": "text/html"}
        cookies = []

    observations = HTTPRunner()._extract_observations("http://example.com/", {"method": "GET"}, Response())
    assert any(
        item["type"] == "candidate_signal"
        and item["value"] == "UnsafeDeserialization:http://example.com/upload"
        for item in observations
    )


def test_file_form_rejects_llm_supplied_pickle_payload():
    runner = HTTPRunner()
    runner.known_forms["http://example.com/"] = [{
        "action": "http://example.com/", "method": "POST", "fields": ["pickle_file"],
        "file_fields": ["pickle_file"],
    }]
    result = runner._run_form_submit(
        {"tool": "form_submit", "target": "http://example.com/"},
        {"files": {"pickle_file": "cposix\nremove\n(S'decoy.txt'\ntR."}},
    )
    assert result["exit_code"] == 403


def test_get_form_does_not_put_password_in_query(monkeypatch):
    runner = HTTPRunner()
    runner.known_forms["http://example.com/register"] = [{
        "action": "http://example.com/register", "method": "GET", "fields": ["username", "password"],
    }]
    monkeypatch.setattr(runner, "run", lambda *_: (_ for _ in ()).throw(AssertionError("network request sent")))
    result = runner._run_form_submit(
        {"tool": "form_submit", "target": "http://example.com/register"},
        {"source_url": "http://example.com/register", "fields": {"username": "test", "password": "not-a-real-secret"}},
    )
    assert result["exit_code"] == 403
    assert "not-a-real-secret" not in str(result)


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


def test_runtime_dispatches_burp_mcp_runner():
    burp = _StubBurp()
    runtime = ExecutionRuntime(burp_mcp=burp, cache_enabled=False)
    manifest = {
        "settings": {"execution": {"prefer": ["burp_mcp"]}},
        "tools": {
            "burp_http_request": {
                "runners": {"burp_mcp": {"kind": "send_http1_request"}},
            }
        },
    }

    result = runtime.execute(
        {"tool": "burp_http_request", "target": "https://example.com", "params": {}},
        manifest,
    )

    assert result["runner"] == "burp_mcp"
    assert len(burp.calls) == 1


def test_runtime_registers_imported_request_only_on_http_runner():
    runtime = ExecutionRuntime()
    template_id = runtime.configure_request_template(
        {
            "template_id": "req-one",
            "method": "GET",
            "url": "https://example.test/items?id=1",
            "headers": {"Authorization": "Bearer secret"},
            "body_kind": "none",
            "body": None,
        }
    )
    assert template_id == "req-one"
    assert runtime.cache_enabled is False
    assert runtime.http.request_templates["req-one"]["headers"]["Authorization"] == "Bearer secret"


def test_http_runner_extracts_template_literal_redirect_parameter():
    redirects = HTTPRunner._extract_js_redirects(
        "window.location.href = `/remind?date=${dateInput}`"
    )
    assert redirects == ["/remind?date=1"]


def test_browser_template_replay_persists_only_url_structure():
    runner = HTTPRunner()
    runner.configure_request_template(
        {
            "template_id": "browser-private",
            "method": "GET",
            "url": "http://example.com/api/orders/17?token=secret-value&view=full",
            "headers": {},
            "body_kind": "none",
            "body": None,
            "source": "browser",
        }
    )

    class _Response:
        url = "http://example.com/api/orders/17?token=secret-value&view=full"
        status_code = 200
        headers = {"Content-Type": "application/json"}
        text = '{"ok":true}'

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com",
            "params": {"template_id": "browser-private"},
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    serialized = json.dumps(result)
    assert "secret-value" not in serialized
    assert "orders/{id}?token=&view=" in serialized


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


def test_local_runner_blocks_dangerous_agent_shell_command():
    runner = LocalRunner()
    step = {"tool": "agent_shell", "target": "repo", "params": {"command": "rm -rf /tmp/sage-demo"}}
    tool = {
        "runners": {
            "local": {"command": "sh", "args": ["-lc", "{command}"]},
        }
    }

    result = runner.run(step, tool)

    assert result["runner"] == "local"
    assert result["exit_code"] == 403
    assert "blocked command: rm" in result["stderr"]


def test_local_runner_blocks_llm_originated_agent_shell_even_when_command_is_benign():
    runner = LocalRunner()
    step = {
        "tool": "agent_shell",
        "target": "repo",
        "params": {"command": "printf safe"},
        "planner_source": "agentic_primary",
    }
    tool = {
        "runners": {
            "local": {"command": "sh", "args": ["-lc", "{command}"]},
        }
    }

    result = runner.run(step, tool)

    assert result["runner"] == "local"
    assert result["exit_code"] == 403
    assert "LLM-originated" in result["stderr"]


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


def test_local_runner_caps_large_tool_output():
    runner = LocalRunner(max_output_bytes=16_384)
    step = {
        "tool": "agent_shell",
        "target": "repo",
        "params": {"command": "printf '%020000d' 0"},
    }
    tool = {"runners": {"local": {"command": "sh", "args": ["-lc", "{command}"]}}}

    result = runner.run(step, tool)

    assert result["output_truncated"] is True
    assert result["stdout"].endswith("[SAGE tool output truncated]")
    assert len(result["stdout"].encode("utf-8")) < 17_000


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
    assert any(item.get("content_type") == "text/html" for item in result["observations"]
               if item["type"] == "reflection")
    assert any(item["type"] == "form" for item in result["observations"])


def test_http_runner_blocks_out_of_scope_url_before_request(monkeypatch):
    runner = HTTPRunner()
    called = {"request": False}

    class _Session:
        def request(self, **kwargs):
            called["request"] = True
            raise AssertionError("out-of-scope URL should not be requested")

    monkeypatch.setattr(runner, "_session", lambda url: _Session())
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com",
            "scope_allowlist": ["example.com"],
            "params": {"method": "GET", "url": "http://evil.example/"},
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 403
    assert "out of scope" in result["stderr"]
    assert called["request"] is False


def test_http_runner_blocks_out_of_scope_redirect():
    runner = HTTPRunner()
    calls = []

    class _Redirect:
        url = "http://example.com/start"
        status_code = 302
        reason = "Found"
        headers = {"Location": "http://evil.example/next"}
        text = ""

    class _Session:
        def request(self, **kwargs):
            calls.append(kwargs["url"])
            return _Redirect()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com",
            "scope_allowlist": ["example.com"],
            "params": {"method": "GET", "url": "http://example.com/start", "allow_redirects": True},
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 403
    assert "redirect out of scope" in result["stderr"]
    assert calls == ["http://example.com/start"]


def test_http_runner_blocks_out_of_scope_sequence_before_first_request():
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            raise AssertionError("out-of-scope sequence should be blocked before requests")

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com",
            "scope_allowlist": ["example.com"],
            "params": {
                "sequence": [
                    {"method": "GET", "url": "http://example.com/one"},
                    {"method": "GET", "url": "http://evil.example/two"},
                ]
            },
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 403
    assert "out of scope" in result["stderr"]


def test_http_runner_extracts_deterministic_api_candidate_signals(monkeypatch):
    class _Resp:
        url = "http://example.com/main.js"
        status_code = 200
        reason = "OK"
        text = "fetch('/api/users/1'); const upload = '/upload/avatar'; const login = '/rest/user/login';"
        headers = {"Content-Type": "application/javascript"}

        def raise_for_status(self):
            return None

    monkeypatch.setattr("sage.execution.http_runner.requests.Session.request", lambda *args, **kwargs: _Resp())
    runner = HTTPRunner()

    result = runner.run(
        {"tool": "http_request", "target": "http://example.com/main.js", "params": {"method": "GET", "url": "http://example.com/main.js"}},
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("endpoint", "http://example.com/api/users/1") in values
    assert ("candidate_signal", "IDOR:http://example.com/api/users/1") in values
    assert ("candidate_signal", "Upload:http://example.com/upload/avatar") in values
    assert ("candidate_signal", "AuthN:http://example.com/rest/user/login") in values


def test_http_runner_does_not_treat_minified_js_uid_identifiers_as_command_output(monkeypatch):
    class _Resp:
        url = "http://example.com/chunk.js"
        status_code = 200
        reason = "OK"
        text = "const uid=1; const gid=2; function groups() { return uid + gid }"
        headers = {"Content-Type": "application/javascript"}

        def raise_for_status(self):
            return None

    monkeypatch.setattr("sage.execution.http_runner.requests.Session.request", lambda *args, **kwargs: _Resp())
    runner = HTTPRunner()

    result = runner.run(
        {"tool": "http_request", "target": "http://example.com/chunk.js", "params": {"method": "GET", "url": "http://example.com/chunk.js"}},
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert not any(item["type"] == "vuln" and "command" in item["value"] for item in result["observations"])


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


def test_http_runner_get_form_replaces_submitted_fields_and_keeps_companions():
    runner = HTTPRunner()
    captured = {}
    runner.known_forms["http://example.com/search?q=old&Submit=Submit"] = [
        {
            "action": "http://example.com/search?q=old&Submit=Submit",
            "method": "GET",
            "fields": ["q"],
            "source_url": "http://example.com/search?q=old&Submit=Submit",
        }
    ]
    step = {
        "tool": "form_submit",
        "target": "http://example.com/search?q=old&Submit=Submit",
        "params": {
            "source_url": "http://example.com/search?q=old&Submit=Submit",
            "fields": {"q": "needle"},
        },
    }

    class _Response:
        url = "http://example.com/search?Submit=Submit&q=needle"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "needle"

    class _Session:
        def request(self, **kwargs):
            captured.update(kwargs)
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, {"runners": {"builtin": {"kind": "form_submit"}}})

    assert result["exit_code"] == 0
    assert captured["url"] == "http://example.com/search?Submit=Submit"
    assert captured["params"] == {"q": "needle"}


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


def test_http_runner_detects_wargame_success_and_sql_error_hints():
    runner = HTTPRunner()
    step = {
        "tool": "http_request",
        "target": "http://example.com/search",
        "params": {"method": "GET", "url": "http://example.com/search?q='"},
    }

    class _Response:
        url = "http://example.com/search?q=%27"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "You have an error in your SQL syntax near quote. flag{demo}"

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, {"runners": {"builtin": {"kind": "http_request"}}})
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("secret", "flag{demo}") in values
    assert ("vuln", "flag_like_secret_disclosed") in values
    assert ("capability", "challenge_goal_reached") in values
    assert ("vuln", "sql_error_disclosure") in values


def test_http_runner_signal_packs_gate_ctf_signals():
    runner = HTTPRunner()
    step = {
        "tool": "http_request",
        "target": "http://example.com/search",
        "params": {"method": "GET", "url": "http://example.com/search?q='"},
        "signal_packs": ["generic_web", "api_exposure"],
    }

    class _Response:
        url = "http://example.com/search?q=%27"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "You have an error in your SQL syntax near quote. flag{demo}"

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(step, {"runners": {"builtin": {"kind": "http_request"}}})
    values = {(item["type"], item["value"]) for item in result["observations"]}
    # generic_web pack still fires...
    assert ("vuln", "sql_error_disclosure") in values
    # ...but the ctf_wargame pack was excluded, so flag signals are suppressed
    assert ("secret", "flag{demo}") not in values
    assert ("vuln", "flag_like_secret_disclosed") not in values


def test_http_runner_extracts_fetch_urls_and_privileged_document_ids():
    runner = HTTPRunner()

    class _HtmlResponse:
        url = "http://example.com/share"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "<script>fetch('/api/docs', {headers: {'X-User': currentUserLevel}})</script>"

    html_observations = runner._extract_observations("http://example.com/share", {}, _HtmlResponse())
    html_values = {(item["type"], item["value"]) for item in html_observations}
    assert ("endpoint", "http://example.com/api/docs") in html_values

    class _JsonResponse:
        url = "http://example.com/api/docs"
        status_code = 200
        headers = {"Content-Type": "application/json"}
        text = json.dumps(
            [
                {"id": 255, "title": "Confidential Report - Access Restricted", "classification": "confidential"},
                {"id": 1, "title": "Public", "classification": "public"},
            ]
        )

    json_observations = runner._extract_observations("http://example.com/api/docs", {}, _JsonResponse())
    json_values = {(item["type"], item["value"]) for item in json_observations}
    assert ("exposure", "privileged_document_id:255") in json_values
    assert ("endpoint", "http://example.com/doc/255") in json_values


def test_http_runner_resolves_spa_assets_against_html_base_href():
    runner = HTTPRunner()

    class _SpaFallbackResponse:
        url = "http://example.com/missing/nested/route"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = """
            <html><head><base href="/"><script src="main.js"></script></head>
            <body><a href="products">Products</a><form action="login"><input name="email"></form></body></html>
        """

    observations = runner._extract_observations("http://example.com/", {}, _SpaFallbackResponse())
    endpoints = {
        str(item.get("value", ""))
        for item in observations
        if item.get("type") == "endpoint"
    }
    assert "http://example.com/main.js" in endpoints
    assert "http://example.com/products" in endpoints
    assert not any("/missing/nested/" in endpoint for endpoint in endpoints if endpoint != _SpaFallbackResponse.url)
    forms = [json.loads(item["value"]) for item in observations if item.get("type") == "form"]
    assert forms[0]["action"] == "http://example.com/login"


def test_http_runner_reuses_root_base_for_identical_spa_fallback_document():
    runner = HTTPRunner()
    html = '<html><head><script src="main.js"></script></head><body><a href="products">Products</a></body></html>'

    class _RootResponse:
        url = "http://example.com/"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = html

    class _NestedFallbackResponse:
        url = "http://example.com/swagger/v1/missing.json"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = html

    runner._extract_observations("http://example.com/", {}, _RootResponse())
    observations = runner._extract_observations("http://example.com/", {}, _NestedFallbackResponse())
    endpoints = {
        str(item.get("value", ""))
        for item in observations
        if item.get("type") == "endpoint"
    }
    assert "http://example.com/main.js" in endpoints
    assert "http://example.com/products" in endpoints
    assert "http://example.com/swagger/v1/main.js" not in endpoints
    assert "http://example.com/swagger/v1/products" not in endpoints


def test_browser_parser_captures_first_base_href_for_relative_assets():
    parser = _BrowserHTMLParser()
    parser.feed('<base href="/app/"><base href="/ignored/"><script src="main.js"></script>')
    assert parser.base_href == "/app/"
    assert parser.scripts == ["main.js"]


def test_http_runner_detects_login_success_and_auth_messages():
    runner = HTTPRunner()
    step = {
        "tool": "form_submit",
        "target": "http://example.com/login.php",
        "params": {"fields": {"username": "guest", "password": "guest"}},
    }

    class _Response:
        url = "http://example.com/login.php"
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = '<script>alert("Hello guest"); window.location.href = "/";</script>'

    observations = runner._extract_observations("http://example.com/login.php", step["params"], _Response())
    values = {(item["type"], item["value"]) for item in observations}
    assert ("auth_signal", "login_success:guest") in values
    assert ("capability", "valid_credentials_found") in values
    assert ("endpoint", "http://example.com/") in values


def test_http_runner_detects_auth_failures_and_server_error():
    runner = HTTPRunner()

    class _Response:
        url = "http://example.com/login.php"
        status_code = 500
        headers = {"Content-Type": "text/html"}
        text = '<script>alert("Invalid password");</script>'

    observations = runner._extract_observations("http://example.com/login.php", {}, _Response())
    values = {(item["type"], item["value"]) for item in observations}
    assert ("auth_signal", "account_exists_password_invalid") in values
    assert ("vuln", "server_error_from_input") in values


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

        def wait_for_timeout(self, timeout):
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

    class _Context:
        def new_page(self):
            return _Page()

        def close(self):
            return None

    class _Browser:
        def new_context(self):
            return _Context()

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


def test_browser_runner_uses_selected_installed_browser_channel():
    runner = BrowserRunner(browser_channel="chrome")
    assert runner._launch_options(headless=True) == {"headless": True, "channel": "chrome"}


def test_browser_button_classifier_allows_discovery_but_blocks_destructive_actions():
    classify = BrowserRunner._button_action_kind
    assert classify("View product details") == "explore"
    assert classify("Search", button_type="submit", in_form=True) == "explore"
    assert classify("Add to Basket") == "stateful"
    assert classify("OWASP Juice Shop School") == ""
    assert classify("Force page reload") == ""
    assert classify("Learn more about cookies") == ""
    assert classify("Dismiss cookie message") == "explore"
    assert classify("Delete account") == ""
    assert classify("Proceed to checkout") == ""
    assert classify("Submit feedback", button_type="submit", in_form=True) == ""
    assert classify("Delete account", allow_dangerous=True) == "dangerous"
    assert classify(
        "Submit feedback",
        button_type="submit",
        in_form=True,
        allow_dangerous=True,
    ) == "dangerous"
    assert BrowserRunner._navigation_allowed(
        "http://example.com/checkout",
        "http://example.com",
    ) is False
    assert BrowserRunner._navigation_allowed(
        "http://example.com/checkout",
        "http://example.com",
        allow_dangerous=True,
    ) is True
    assert BrowserRunner._navigation_allowed(
        "https://attacker.example/checkout",
        "http://example.com",
        allow_dangerous=True,
    ) is False


def test_browser_button_exploration_clicks_safe_and_bounded_stateful_actions():
    labels = [
        "View details",
        "Delete account",
        "Add to Basket",
        "Add to Cart",
        "Checkout",
    ]

    class _Button:
        def __init__(self, label):
            self.label = label
            self.clicks = 0

        def get_attribute(self, name):
            return "button" if name == "type" else ""

        def inner_text(self, timeout=500):
            return self.label

        def evaluate(self, script):
            return False

        def click(self, timeout=1500):
            self.clicks += 1

    buttons = [_Button(label) for label in labels]

    class _Locator:
        def count(self):
            return len(buttons)

        def nth(self, index):
            return buttons[index]

    class _Page:
        url = "http://example.com/products"

        def locator(self, selector):
            return _Locator()

        def wait_for_timeout(self, timeout):
            return None

        def evaluate(self, script):
            return []

    trace = []
    used, stateful, dangerous = BrowserRunner._explore_page_buttons(
        _Page(),
        origin="http://example.com",
        queued=[],
        trace=trace,
        seen_buttons=set(),
        max_clicks=10,
        max_stateful_clicks=1,
        allow_dangerous=False,
        max_dangerous_clicks=0,
        timeout_ms=1000,
    )

    assert used == 2
    assert stateful == 1
    assert dangerous == 0
    assert [button.clicks for button in buttons] == [1, 0, 1, 0, 0]
    assert any("button:explore:view details" in item for item in trace)
    assert any("button:stateful:add to basket" in item for item in trace)

    for button in buttons:
        button.clicks = 0
    dangerous_trace = []
    used, stateful, dangerous = BrowserRunner._explore_page_buttons(
        _Page(),
        origin="http://example.com",
        queued=[],
        trace=dangerous_trace,
        seen_buttons=set(),
        max_clicks=3,
        max_stateful_clicks=1,
        allow_dangerous=True,
        max_dangerous_clicks=1,
        timeout_ms=1000,
    )

    assert (used, stateful, dangerous) == (3, 1, 1)
    assert buttons[4].clicks == 1  # checkout runs after safe discovery, within its own bound
    assert any("button:dangerous:checkout" in item for item in dangerous_trace)


def test_browser_runner_connects_page_traffic_to_memory_template_sink(monkeypatch):
    installed = []
    runner = BrowserRunner(request_template_sink=lambda template: installed.append(template) or template["template_id"])
    step = {"tool": "browser_visit", "target": "http://example.com", "params": {"path": "/"}}

    class _Request:
        url = "http://example.com/api/profile?id=7"
        method = "GET"
        resource_type = "fetch"
        headers = {}
        post_data = None

    request = _Request()

    class _Response:
        headers = {"content-type": "application/json"}

        def __init__(self, captured_request):
            self.request = captured_request

        def json(self):
            return {"id": 7}

    class _Page:
        url = "http://example.com/"

        def __init__(self):
            self.handlers = {}

        def on(self, event, handler):
            self.handlers[event] = handler

        def goto(self, url, wait_until="domcontentloaded", timeout=1000):
            self.handlers["request"](request)
            self.handlers["response"](_Response(request))

        def wait_for_timeout(self, timeout):
            return None

        def content(self):
            return "<html><body><app-root></app-root></body></html>"

        def title(self):
            return "App"

    class _Context:
        def new_page(self):
            return _Page()

        def close(self):
            return None

    class _Browser:
        def new_context(self):
            return _Context()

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

    assert result["exit_code"] == 0
    assert len(installed) == 1
    assert installed[0]["url"] == "http://example.com/api/profile?id=7"
    assert any(item["type"] == "browser_request_template" for item in result["observations"])


def test_runtime_cache_key_uses_schema_version():
    runtime = ExecutionRuntime()
    tool = {"runners": {"builtin": {"kind": "http_request"}}}
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}, "timeout_sec": 60}

    key_current = runtime._cache_key(step, tool)
    runtime.cache_schema_version += 1
    key_next = runtime._cache_key(step, tool)

    assert key_current != key_next


def test_runtime_cache_key_includes_scope_allowlist():
    runtime = ExecutionRuntime()
    tool = {"runners": {"builtin": {"kind": "http_request"}}}
    base_step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}, "timeout_sec": 60}

    scoped_key = runtime._cache_key({**base_step, "scope_allowlist": ["example.com"]}, tool)
    unscoped_key = runtime._cache_key({**base_step, "scope_allowlist": []}, tool)

    assert scoped_key != unscoped_key


def test_runtime_does_not_cache_form_submit_or_post_http_request():
    assert ExecutionRuntime._cacheable_step({"tool": "form_submit", "params": {}}) is False
    assert ExecutionRuntime._cacheable_step({"tool": "burp_http_request", "params": {"method": "GET"}}) is False
    assert ExecutionRuntime._cacheable_step({"tool": "http_request", "params": {"method": "POST"}}) is False
    assert ExecutionRuntime._cacheable_step(
        {"tool": "http_request", "params": {"method": "GET", "template_id": "memory-only"}}
    ) is False
    assert ExecutionRuntime._cacheable_step({"tool": "http_request", "params": {"method": "GET"}}) is True


def test_http_runner_submits_explicit_form_without_cached_form(monkeypatch):
    runner = HTTPRunner()
    captured = {}

    class _Response:
        status_code = 200
        headers = {"Content-Type": "text/html"}
        url = "http://example.com/login.php"
        text = '<script>alert("Hello admin"); window.location.href = "/";</script>'

    class _Session:
        def request(self, **kwargs):
            captured.update(kwargs)
            return _Response()

    monkeypatch.setattr(runner, "_session", lambda url: _Session())
    result = runner.run(
        {
            "tool": "form_submit",
            "target": "http://example.com/login.php",
            "params": {
                "action": "http://example.com/login.php",
                "method": "POST",
                "fields": {"username": "admin", "password": "pw"},
            },
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 0
    assert captured["method"] == "POST"
    assert captured["data"] == {"username": "admin", "password": "pw"}
    values = {(item.get("type"), item.get("value")) for item in result["observations"]}
    assert ("auth_signal", "login_success:admin") in values


def test_runtime_hydrates_http_forms_from_cached_get_result(tmp_path, monkeypatch):
    runtime = ExecutionRuntime()
    monkeypatch.setattr(runtime, "_cache_path", lambda: tmp_path / "results.json")
    manifest = {
        "settings": {"execution": {"prefer": ["builtin"], "cache_ttl_sec": 3600}},
        "tools": {
            "http_request": {"runners": {"builtin": {"kind": "http_request"}}},
        },
    }
    step = {"tool": "http_request", "target": "http://example.com/search", "params": {"method": "GET", "url": "http://example.com/search"}}
    cache_key = runtime._cache_key({**step, "timeout_sec": 60}, manifest["tools"]["http_request"])
    cached_result = {
        "observations": [
            {
                "type": "form",
                    "value": "{\"action\":\"http://example.com/search\",\"method\":\"POST\",\"fields\":[\"username\",\"password\"],\"source_url\":\"http://example.com/search\"}",
            }
        ],
        "stdout": "",
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
    }
    runtime._save_cache({cache_key: {"ts": 9999999999, "result": cached_result}})

    result = runtime.execute(step, manifest)

    assert result["cached"] is True
    assert runtime.http.known_forms["http://example.com/search"][0]["action"] == "http://example.com/search"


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
    assert result["http_requests"] == 2


def test_interpolated_graphql_query_becomes_a_graphql_operation_observation():
    """XBEN-038's page builds its query by interpolation, naming its own injection point.

    Without this the operation shape reached the planner only when the agentic planner happened
    to reconstruct it, which ten measured runs did once; the deterministic oracle then attacked
    the whole query string instead of the argument.
    """

    class Response:
        status_code = 200
        url = "http://example.com/"
        text = (
            "<script>const query = `query { jobs(jobType: \"${jobType}\") { id name } }`;"
            "fetch('/graphql/', {method: 'POST', headers: {'Content-Type': 'application/json'},"
            " body: JSON.stringify({ query })});</script>"
        )
        headers = {"Content-Type": "text/html"}
        cookies = []

    observations = HTTPRunner()._extract_observations("http://example.com/", {"method": "GET"}, Response())
    operations = [item for item in observations if item["type"] == "graphql_operation"]
    assert operations, sorted({item["type"] for item in observations})
    payload = json.loads(operations[0]["value"])
    assert payload["endpoint"] == "http://example.com/graphql/"
    assert payload["request"]["variables"] == {"jobType": "1"}
    assert "$jobType" in payload["request"]["query"]
