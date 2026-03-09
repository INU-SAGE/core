from sage.llm.client import LLMClient, LLMClientError


def test_extract_json_object_parses_wrapped_response():
    raw = "some prefix {\"ok\": true, \"value\": 1} trailing text"
    parsed = LLMClient._extract_json_object(raw)
    assert parsed["ok"] is True
    assert parsed["value"] == 1


def test_extract_json_object_raises_without_object():
    try:
        LLMClient._extract_json_object("no object here")
    except LLMClientError as exc:
        assert "did not contain a JSON object" in str(exc)
        return
    raise AssertionError("expected LLMClientError")


def test_provider_auto_detects_ollama():
    client = LLMClient(base_url="http://127.0.0.1:11434", provider="auto")
    assert client._provider_kind() == "ollama"


def test_provider_auto_defaults_openai():
    client = LLMClient(base_url="http://127.0.0.1:8000/v1", provider="auto")
    assert client._provider_kind() == "openai"


def test_provider_rejects_invalid_value():
    client = LLMClient(provider="invalid-provider")
    try:
        client._provider_kind()
    except LLMClientError as exc:
        assert "unsupported llm provider" in str(exc)
        return
    raise AssertionError("expected LLMClientError")
