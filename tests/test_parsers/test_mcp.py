from sage.parsers.api.mcp import parse


def test_mcp_parse_detects_protocol_and_tools():
    stdout = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"tools":[{"name":"read_file"},{"name":"run_shell"}]}}'
    )
    out = parse(stdout, "")
    values = {(item["type"], item["value"]) for item in out["observations"]}
    assert ("service", "mcp") in values
    assert ("capability", "mcp_protocol") in values
    assert ("capability", "mcp_tools") in values
    assert ("exposure", "mcp_tools_listed") in values
    assert ("capability", "tool:read_file") in values


def test_mcp_parse_detects_sse_transport():
    stdout = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "\r\n"
        'event: message\ndata: {"jsonrpc":"2.0"}\n'
    )
    out = parse(stdout, "")
    values = {(item["type"], item["value"]) for item in out["observations"]}
    assert ("service", "mcp_sse") in values
