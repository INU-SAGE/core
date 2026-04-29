import io

from sage.targets.detector import detect_mcp_endpoint


class _Response:
    def __init__(self, body: str, content_type: str):
        self._body = io.BytesIO(body.encode("utf-8"))
        self.headers = {"Content-Type": content_type}

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_detect_mcp_endpoint_identifies_sse(monkeypatch):
    def _fake_urlopen(req, timeout=2):
        return _Response("event: endpoint\ndata: /messages?sessionId=abc\n\n", "text/event-stream")

    monkeypatch.setattr("sage.targets.detector.request.urlopen", _fake_urlopen)

    result = detect_mcp_endpoint("http://example.com/api")

    assert result.is_mcp is True
    assert result.transport == "sse"


def test_detect_mcp_endpoint_identifies_initialize_jsonrpc(monkeypatch):
    calls = {"count": 0}

    def _fake_urlopen(req, timeout=2):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("no get signal")
        return _Response(
            '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"demo"}}}',
            "application/json",
        )

    monkeypatch.setattr("sage.targets.detector.request.urlopen", _fake_urlopen)

    result = detect_mcp_endpoint("http://example.com/api")

    assert result.is_mcp is True
    assert result.transport == "http_jsonrpc"


def test_detect_mcp_endpoint_rejects_non_web_target(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("x", encoding="utf-8")
    result = detect_mcp_endpoint(str(sample))

    assert result.is_mcp is False
    assert result.reason == "not_web_target"
