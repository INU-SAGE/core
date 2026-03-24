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


def test_generate_text_routes_to_openai(monkeypatch):
    client = LLMClient(base_url="http://127.0.0.1:8000/v1", provider="openai")

    monkeypatch.setattr(
        client,
        "_resolve_runtime_config",
        lambda: ("openai", "http://127.0.0.1:8000/v1", "model-a"),
    )
    monkeypatch.setattr(
        client,
        "_generate_openai_text",
        lambda system_prompt, user_prompt, base_url=None, model=None: "ok",
    )

    assert client.generate_text("sys", "user") == "ok"


def test_resolve_runtime_config_prefers_reachable_ollama(monkeypatch):
    client = LLMClient(provider="auto")

    monkeypatch.setattr(client, "_ensure_ollama_running", lambda: None)
    monkeypatch.setattr(client, "_resolve_ollama_model", lambda base_url, requested_model: "qwen2.5")

    provider, base_url, model = client._resolve_runtime_config()

    assert provider == "ollama"
    assert base_url == "http://127.0.0.1:11434"
    assert model == "qwen2.5"
