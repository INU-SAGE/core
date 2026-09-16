from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import platform
import shutil
import ssl
import sys
import threading

import pytest
import requests

from sage.core.budget import HTTPRequestBudget
from sage.core.scope_guard import ScopeGuard
from sage.execution.browser_runner import BrowserRunner
from sage.execution.counting_proxy import (
    CountingHTTPProxy,
    TLSCertificateAuthority,
    proxied_loopback_target,
)
from sage.execution.container_runner import ContainerRunner
from sage.execution.local_runner import LocalRunner
from sage.execution.remote_runner import RemoteRunner


def _server() -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"metered-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/"


def _https_server() -> tuple[ThreadingHTTPServer, str, TLSCertificateAuthority]:
    server, url = _server()
    authority = TLSCertificateAuthority()
    cert, key = authority.leaf("127.0.0.1")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server, url.replace("http://", "https://"), authority


def test_counting_proxy_forwards_and_counts_plain_http_exactly():
    upstream, url = _server()
    budget = HTTPRequestBudget(max_requests=3)
    try:
        with CountingHTTPProxy(budget=budget, allowlist=["127.0.0.1"]) as proxy:
            response = requests.get(url, proxies={"http": proxy.url}, timeout=2)
            metrics = proxy.result_metrics()
        assert response.status_code == 200
        assert response.text == "metered-ok"
        assert metrics["http_requests"] == 1
        assert metrics["network_accounting"] == "exact"
        assert budget.to_dict()["requests_by_channel"] == {"external_tool_http": 1}
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_loopback_alias_is_forced_through_proxy_and_restored():
    upstream, url = _server()
    budget = HTTPRequestBudget(max_requests=3)
    alias_url, rewrites, replacements = proxied_loopback_target(url)
    assert "sage-metered-target.invalid" in alias_url
    try:
        with CountingHTTPProxy(
            budget=budget,
            allowlist=["127.0.0.1"],
            url_rewrites=rewrites,
        ) as proxy:
            response = requests.get(alias_url, proxies={"http": proxy.url}, timeout=2)
        assert response.status_code == 200
        assert response.text == "metered-ok"
        assert replacements
        assert budget.to_dict()["requests_by_channel"] == {"external_tool_http": 1}
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_counting_proxy_rejects_before_second_request_at_budget_limit():
    upstream, url = _server()
    budget = HTTPRequestBudget(max_requests=1)
    try:
        with CountingHTTPProxy(budget=budget, allowlist=["127.0.0.1"]) as proxy:
            proxies = {"http": proxy.url}
            assert requests.get(url, proxies=proxies, timeout=2).status_code == 200
            denied = requests.get(url, proxies=proxies, timeout=2)
            metrics = proxy.result_metrics()
        assert denied.status_code == 429
        assert metrics["budget_exhausted"] is True
        assert metrics["http_requests"] == 1
        assert budget.to_dict()["used_requests"] == 1
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_counting_proxy_denies_domain_resolving_to_unapproved_private_ip():
    budget = HTTPRequestBudget(max_requests=3)

    def private_resolver(host, port, **kwargs):
        return [(2, 1, 6, "", ("10.0.0.8", port))]

    with CountingHTTPProxy(budget=budget, allowlist=["*.example.test"]) as proxy:
        assert proxy._server is not None
        proxy._server.scope_guard = ScopeGuard(resolver=private_resolver)
        response = requests.get(
            "http://app.example.test/",
            proxies={"http": proxy.url},
            timeout=2,
        )

    assert response.status_code == 403
    assert "resolved_ip_not_allowlisted" in response.text
    assert budget.to_dict()["used_requests"] == 0


def test_counting_proxy_blocks_dns_answer_change_after_pin():
    upstream, url = _server()
    port = upstream.server_address[1]
    answers = [["127.0.0.1"], ["127.0.0.2"]]

    def changing_resolver(host, requested_port, **kwargs):
        return [(2, 1, 6, "", (ip, requested_port)) for ip in answers.pop(0)]

    budget = HTTPRequestBudget(max_requests=3)
    try:
        with CountingHTTPProxy(
            budget=budget,
            allowlist=["*.example.test", "127.0.0.0/8"],
        ) as proxy:
            assert proxy._server is not None
            proxy._server.scope_guard = ScopeGuard(resolver=changing_resolver)
            target = f"http://app.example.test:{port}/"
            first = requests.get(target, proxies={"http": proxy.url}, timeout=2)
            second = requests.get(target, proxies={"http": proxy.url}, timeout=2)

        assert first.status_code == 200
        assert second.status_code == 403
        assert "dns_pin_mismatch" in second.text
        assert budget.to_dict()["used_requests"] == 1
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_counting_proxy_intercepts_https_and_counts_inner_request_exactly():
    upstream, url, upstream_ca = _https_server()
    budget = HTTPRequestBudget(max_requests=3)
    try:
        with CountingHTTPProxy(
            budget=budget,
            allowlist=["127.0.0.1"],
            enable_tls_intercept=True,
            upstream_verify=False,
        ) as proxy:
            response = requests.get(
                url,
                proxies={"https": proxy.url},
                verify=proxy.ca_cert_path,
                timeout=3,
            )
            metrics = proxy.result_metrics()
        assert response.status_code == 200
        assert response.text == "metered-ok"
        assert metrics["http_requests"] == 1
        assert metrics["network_connect_tunnels"] == 0
        assert metrics["network_tls_intercepted_tunnels"] == 1
        assert metrics["network_tls_interception_failures"] == 0
        assert metrics["network_accounting"] == "exact"
    finally:
        upstream.shutdown()
        upstream.server_close()
        upstream_ca.close()


@pytest.mark.skipif(platform.system() != "Darwin", reason="macOS sandbox-exec integration")
def test_local_runner_os_sandbox_blocks_direct_loopback_bypass():
    upstream, url = _server()
    budget = HTTPRequestBudget(max_requests=3)
    runner = LocalRunner(request_budget=budget)
    script = (
        "import requests,sys; "
        "print(requests.get(sys.argv[1],timeout=2).text); "
        "s=requests.Session(); s.trust_env=False; "
        "\ntry: s.get(sys.argv[2],timeout=.5); print('direct-open')"
        "\nexcept requests.RequestException: print('direct-blocked')"
    )
    tool = {
        "runners": {
            "local": {
                "command": sys.executable,
                "args": ["-c", script, "{target}", url],
            }
        }
    }
    try:
        result = runner.run(
            {"tool": "metered", "target": url, "scope_allowlist": ["127.0.0.1"], "params": {}},
            tool,
        )
        assert result["exit_code"] == 0
        assert "metered-ok" in result["stdout"]
        assert "direct-blocked" in result["stdout"]
        assert "direct-open" not in result["stdout"]
        assert result["network_egress_enforcement"] == "os_sandbox"
        assert result["http_requests"] == 1
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_local_runner_routes_subprocess_http_through_shared_proxy(monkeypatch):
    monkeypatch.setenv("SAGE_EGRESS_MODE", "audit")
    upstream, url = _server()
    budget = HTTPRequestBudget(max_requests=3)
    runner = LocalRunner(request_budget=budget)
    script = "import requests,sys; print(requests.get(sys.argv[1], timeout=2).text)"
    tool = {"runners": {"local": {"command": sys.executable, "args": ["-c", script, "{target}"]}}}
    try:
        result = runner.run(
            {"tool": "metered", "target": url, "scope_allowlist": ["127.0.0.1"], "params": {}},
            tool,
        )
        assert result["exit_code"] == 0
        assert result["stdout"].strip() == "metered-ok"
        assert result["http_requests"] == 1
        assert result["network_request_channels"] == {"external_tool_http": 1}
        assert result["network_accounting"] == "exact"
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_browser_route_consumes_shared_budget_before_continue():
    budget = HTTPRequestBudget(max_requests=1)
    runner = BrowserRunner(request_budget=budget)
    tracker = {"requests": 0, "budget_exhausted": False, "error": ""}
    token = runner._run_metrics.set(tracker)
    captured = {}

    class _Context:
        def route(self, pattern, handler):
            captured["handler"] = handler

    class _Browser:
        def new_context(self):
            return _Context()

    class _Request:
        url = "http://example.com/app.js"

    class _Route:
        continued = 0
        aborted = 0

        def continue_(self):
            self.continued += 1

        def abort(self, reason):
            self.aborted += 1

    try:
        runner._new_context(_Browser())
        first, second = _Route(), _Route()
        captured["handler"](first, _Request())
        captured["handler"](second, _Request())
    finally:
        runner._run_metrics.reset(token)

    assert first.continued == 1 and first.aborted == 0
    assert second.continued == 0 and second.aborted == 1
    assert tracker["requests"] == 1
    assert tracker["budget_exhausted"] is True
    assert budget.to_dict()["requests_by_channel"] == {"browser": 1}


def test_browser_route_blocks_out_of_scope_subresource_before_budget():
    budget = HTTPRequestBudget(max_requests=2)
    runner = BrowserRunner(request_budget=budget)
    tracker = {
        "requests": 0,
        "budget_exhausted": False,
        "error": "",
        "metering_active": False,
        "scope_denied": 0,
        "concurrency_denied": 0,
        "allowlist": ["example.com"],
        "active_leases": {},
    }
    token = runner._run_metrics.set(tracker)
    captured = {}

    class _Context:
        def route(self, pattern, handler):
            captured["handler"] = handler

    class _Browser:
        def new_context(self):
            return _Context()

    class _Request:
        url = "https://analytics.invalid/script.js"

    class _Route:
        continued = 0
        aborted = 0

        def continue_(self):
            self.continued += 1

        def abort(self, reason):
            self.aborted += 1

    try:
        runner._new_context(_Browser())
        route = _Route()
        captured["handler"](route, _Request())
    finally:
        runner._run_metrics.reset(token)

    assert route.continued == 0
    assert route.aborted == 1
    assert tracker["scope_denied"] == 1
    assert budget.to_dict()["used_requests"] == 0


def test_browser_allows_chromium_concurrent_requests_without_global_slot_rejection():
    budget = HTTPRequestBudget(max_requests=2, max_concurrency=1)
    runner = BrowserRunner(request_budget=budget)
    tracker = {
        "requests": 0,
        "budget_exhausted": False,
        "error": "",
        "metering_active": False,
        "scope_denied": 0,
        "concurrency_denied": 0,
        "allowlist": ["example.com"],
        "active_leases": {},
    }
    token = runner._run_metrics.set(tracker)
    captured = {}

    class _Context:
        def route(self, pattern, handler):
            captured["handler"] = handler

        def on(self, event, handler):
            captured[event] = handler

    class _Browser:
        def new_context(self):
            return _Context()

    class _Request:
        url = "http://example.com/app.js"

    class _Route:
        def continue_(self):
            return None

        def abort(self, reason):
            raise AssertionError(reason)

    try:
        runner._new_context(_Browser())
        captured["handler"](_Route(), _Request())
        captured["handler"](_Route(), _Request())
    finally:
        runner._run_metrics.reset(token)

    assert tracker["requests"] == 2
    assert tracker["concurrency_denied"] == 0
    assert budget.to_dict()["used_requests"] == 2
    assert budget.to_dict()["active_requests"] == 0
    assert budget.to_dict()["peak_active_requests"] == 0


def test_container_runner_passes_proxy_environment_into_container(monkeypatch):
    captured = {}

    class _Proc:
        stdout = "ok"
        stderr = ""
        returncode = 0

    def fake_run(command, **kwargs):
        captured["command"] = command
        return _Proc()

    monkeypatch.setattr("sage.execution.container_runner.subprocess.run", fake_run)
    result = ContainerRunner()._run(
        {"tool": "probe", "target": "http://example.com", "params": {}},
        {"runners": {"container": {"image": "probe:latest", "command": "probe", "args": ["{target}"]}}},
        proxy_env={"HTTP_PROXY": "http://127.0.0.1:12345"},
    )

    assert result["exit_code"] == 0
    command = captured["command"]
    env_index = command.index("--env")
    assert command[env_index + 1] == "HTTP_PROXY=http://127.0.0.1:12345"
    assert command[-3:] == ["probe:latest", "probe", "http://example.com"]


def test_container_runner_can_use_image_entrypoint(monkeypatch):
    captured = {}

    class _Proc:
        stdout = "ok"
        stderr = ""
        returncode = 0

    def fake_run(command, **kwargs):
        captured["command"] = command
        return _Proc()

    monkeypatch.setattr("sage.execution.container_runner.subprocess.run", fake_run)
    result = ContainerRunner()._run(
        {"tool": "probe", "target": "http://example.com", "params": {}},
        {
            "runners": {
                "container": {
                    "image": "probe:latest",
                    "command": "probe",
                    "use_image_entrypoint": True,
                    "args": ["{target}"],
                }
            }
        },
    )

    assert result["exit_code"] == 0
    assert captured["command"][-2:] == ["probe:latest", "http://example.com"]


@pytest.mark.skipif(not shutil.which("docker"), reason="requires docker for container egress isolation")
def test_container_runner_docker_internal_network_blocks_direct_bypass():
    upstream, url = _server()
    runner = ContainerRunner(request_budget=HTTPRequestBudget(max_requests=3))
    # The marker distinguishes real isolation from an environment-level firewall that merely
    # filters the HTTP response: a --internal Docker network has no default route at all, so a
    # bypass attempt fails at the socket layer ("Network is unreachable"), not with an HTTP
    # response. A non-isolated network (e.g. "bridge") would get a reachable-but-filtered reply
    # here instead, which must NOT be confused with real isolation.
    script = (
        "import sys, urllib.request as u\n"
        "print(u.urlopen(sys.argv[1], timeout=5).read().decode())\n"
        "opener = u.build_opener(u.ProxyHandler({{}}))\n"
        "try:\n"
        "    opener.open('http://1.1.1.1', timeout=3)\n"
        "    print('direct-open')\n"
        "except OSError as e:\n"
        "    print('direct-blocked:' + repr(e))\n"
    )
    tool = {
        "runners": {
            "container": {
                "image": "python:3.12-slim",
                "command": "python3",
                "network_access": "http",
                "args": ["-c", script, "{target}"],
            }
        }
    }
    try:
        result = runner.run(
            {
                "tool": "metered",
                "target": url,
                "scope_allowlist": ["127.0.0.1"],
                "params": {},
                "timeout_sec": 30,
            },
            tool,
        )
        assert result["exit_code"] == 0, result.get("stderr")
        assert "metered-ok" in result["stdout"]
        assert "direct-open" not in result["stdout"]
        # Not just "blocked" (a filtered-but-reachable reply would also print a "blocked"-shaped
        # line) - the internal network must have no route at all.
        assert "Network is unreachable" in result["stdout"]
        assert result["network_egress_enforcement"] == "docker_internal_network"
    finally:
        upstream.shutdown()
        upstream.server_close()


def test_success_without_proxy_traffic_is_not_reported_as_exact(monkeypatch):
    monkeypatch.setenv("SAGE_EGRESS_MODE", "audit")
    class _Proc:
        stdout = "ok"
        stderr = ""
        returncode = 0

    monkeypatch.setattr("sage.execution.local_runner.subprocess.run", lambda *args, **kwargs: _Proc())
    monkeypatch.setattr("sage.execution.local_runner.shutil.which", lambda *args, **kwargs: "/bin/probe")
    result = LocalRunner(request_budget=HTTPRequestBudget(max_requests=3)).run(
        {"tool": "probe", "target": "http://example.com", "params": {}},
        {"runners": {"local": {"command": "probe", "args": ["{target}"]}}},
    )

    assert result["exit_code"] == 0
    assert result["http_requests"] == 0
    assert result["network_accounting"] == "unverified_zero"
    assert result["network_proxy_bypassed"] is True


def test_remote_web_runner_fails_closed_for_url_parameter(monkeypatch):
    monkeypatch.setenv("SAGE_REMOTE_HOST", "scanner.internal")
    monkeypatch.delenv("SAGE_ALLOW_UNMETERED_REMOTE", raising=False)
    monkeypatch.setattr(
        "sage.execution.remote_runner.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("ssh must not run")),
    )
    result = RemoteRunner(request_budget=HTTPRequestBudget(max_requests=3)).run(
        {"tool": "probe", "target": "inventory", "params": {"url": "http://example.com"}},
        {"runners": {"remote": {"command": "probe", "args": ["{url}"]}}},
    )

    assert result["exit_code"] == 75
    assert result["network_accounting"] == "unavailable"
    assert "exact request accounting is unavailable" in result["stderr"]


def test_strict_mode_blocks_unmetered_raw_network_tools(monkeypatch):
    monkeypatch.setenv("SAGE_EGRESS_MODE", "strict")
    monkeypatch.setattr(
        "sage.execution.local_runner.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("raw tool must not run")),
    )
    result = LocalRunner(request_budget=HTTPRequestBudget(max_requests=3)).run(
        {"tool": "naabu", "target": "example.com", "params": {}},
        {"runners": {"local": {"command": "naabu", "network_access": "raw"}}},
    )

    assert result["exit_code"] == 76
    assert result["network_accounting"] == "unavailable"
    assert "raw network tool blocked" in result["stderr"]


def test_remote_web_runner_requires_opt_in_and_charges_session(monkeypatch):
    class _Proc:
        stdout = "ok"
        stderr = ""
        returncode = 0

    monkeypatch.setenv("SAGE_REMOTE_HOST", "scanner.internal")
    monkeypatch.setenv("SAGE_ALLOW_UNMETERED_REMOTE", "1")
    monkeypatch.setenv("SAGE_EGRESS_MODE", "audit")
    monkeypatch.setattr("sage.execution.remote_runner.subprocess.run", lambda *args, **kwargs: _Proc())
    budget = HTTPRequestBudget(max_requests=3)
    result = RemoteRunner(request_budget=budget).run(
        {"tool": "probe", "target": "http://example.com", "params": {}},
        {"runners": {"remote": {"command": "probe", "args": ["{target}"]}}},
    )

    assert result["exit_code"] == 0
    assert result["http_requests"] == 1
    assert result["network_accounting"] == "remote_session_only"
    assert result["network_request_channels"] == {"external_remote_session": 1}
    assert budget.to_dict()["requests_by_channel"] == {"external_remote_session": 1}
