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
    assert runtime.http.request_templates["req-one"]["headers"]["Authorization"] == "Bearer secret"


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
    assert ExecutionRuntime._cacheable_step({"tool": "http_request", "params": {"method": "POST"}}) is False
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
