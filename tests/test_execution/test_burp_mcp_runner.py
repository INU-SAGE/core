from __future__ import annotations

import requests

from sage.core.budget import HTTPRequestBudget
from sage.core.scope_guard import ScopeGuard
from sage.execution.burp_mcp_runner import BurpMCPRunner, _response_parts, _tool_text


class _Client:
    def __init__(self) -> None:
        self.calls = []

    def call_tool(self, name, arguments, timeout=30):
        self.calls.append((name, arguments, timeout))
        return {
            "content": [
                {
                    "type": "text",
                    "text": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nSAGE_MARKER",
                }
            ]
        }


class _FailingClient:
    def call_tool(self, name, arguments, timeout=30):
        raise requests.ConnectionError("Burp MCP disconnected")


def _public_scope_guard():
    def resolver(host, port, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", port))]

    return ScopeGuard(resolver=resolver)


def _step(**overrides):
    step = {
        "tool": "burp_http_request",
        "target": "https://example.com/search",
        "scope_allowlist": ["example.com"],
        "params": {"method": "GET", "params": {"q": "SAGE_MARKER"}},
        "timeout_sec": 10,
    }
    step.update(overrides)
    return step


def test_burp_runner_requires_enablement_and_approval():
    disabled = BurpMCPRunner().run(_step(), {})
    unapproved = BurpMCPRunner(enabled=True).run(_step(), {})

    assert disabled["exit_code"] == 127
    assert unapproved["exit_code"] == 403


def test_burp_runner_restricts_mcp_server_to_loopback():
    result = BurpMCPRunner(
        enabled=True,
        approved=True,
        endpoint="https://burp.example.net/mcp",
    ).run(_step(), {})

    assert result["exit_code"] == 403
    assert "loopback" in result["stderr"]


def test_burp_runner_blocks_out_of_scope_target():
    result = BurpMCPRunner(enabled=True, approved=True).run(
        _step(target="https://outside.example/search", scope_allowlist=["example.com"]),
        {},
    )

    assert result["exit_code"] == 77
    assert "out of scope" in result["stderr"]


def test_burp_runner_sends_bounded_request_and_accounts_for_it():
    client = _Client()
    budget = HTTPRequestBudget(max_requests=2, max_concurrency=1)
    runner = BurpMCPRunner(
        enabled=True,
        approved=True,
        client=client,
        request_budget=budget,
        scope_guard=_public_scope_guard(),
    )

    result = runner.run(_step(), {})

    assert result["exit_code"] == 0
    assert result["runner"] == "burp_mcp"
    assert result["network_request_channels"] == {"burp_mcp_http": 1}
    assert budget.requests_by_channel == {"burp_mcp_http": 1}
    name, arguments, timeout = client.calls[0]
    assert name == "send_http1_request"
    assert arguments["targetHostname"] == "example.com"
    assert arguments["targetPort"] == 443
    assert arguments["usesHttps"] is True
    assert "GET /search?q=SAGE_MARKER HTTP/1.1" in arguments["content"]
    assert timeout == 10
    values = {(item["type"], item["value"]) for item in result["observations"]}
    assert ("integration", "burp_mcp_replay") in values
    assert ("http_status", "200") in values


def test_burp_runner_blocks_state_changing_methods():
    result = BurpMCPRunner(enabled=True, approved=True).run(
        _step(params={"method": "DELETE"}),
        {},
    )

    assert result["exit_code"] == 403
    assert "blocked HTTP method" in result["stderr"]


def test_burp_runner_blocks_state_changing_paths():
    result = BurpMCPRunner(enabled=True, approved=True).run(
        _step(target="https://example.com/account/delete"),
        {},
    )

    assert result["exit_code"] == 403
    assert "state-changing path" in result["stderr"]


def test_burp_disconnect_fails_only_the_optional_replay():
    runner = BurpMCPRunner(
        enabled=True,
        approved=True,
        client=_FailingClient(),
        scope_guard=_public_scope_guard(),
    )

    result = runner.run(_step(), {})

    assert result["exit_code"] == 1
    assert result["runner"] == "burp_mcp"
    assert "disconnected" in result["stderr"]
    assert result["observations"] == []


def test_burp_runner_rejects_allowlisted_hostname_resolving_to_private_ip():
    client = _Client()

    def private_resolver(host, port, **kwargs):
        return [(2, 1, 6, "", ("10.0.0.8", port))]

    runner = BurpMCPRunner(
        enabled=True,
        approved=True,
        client=client,
        scope_guard=ScopeGuard(resolver=private_resolver),
    )

    result = runner.run(_step(), {})

    assert result["exit_code"] == 77
    assert "resolved_ip_not_allowlisted" in result["stderr"]
    assert client.calls == []


def test_burp_tool_result_and_http_response_parsing():
    text = _tool_text({"content": [{"type": "text", "text": "prefix\nHTTP/1.1 204 No Content\r\nX-Test: yes\r\n\r\n"}]})
    status, headers, body = _response_parts(text)

    assert status == 204
    assert headers == {"X-Test": "yes"}
    assert body == ""


def test_burp_montoya_wrapped_response_parsing():
    raw = (
        "HttpRequestResponse{httpRequest=GET / HTTP/1.1\r\nHost: example.com\r\n\r\n, "
        "httpResponse=HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello}"
    )

    status, headers, body = _response_parts(raw)

    assert status == 200
    assert headers == {"Content-Type": "text/plain"}
    assert body == "hello"
