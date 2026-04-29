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


def test_from_env_prefers_scoped_prefix(monkeypatch):
    monkeypatch.setenv("SAGE_LLM_MODEL", "shared-model")
    monkeypatch.setenv("SAGE_PLANNER_LLM_MODEL", "planner-model")
    monkeypatch.setenv("SAGE_PLANNER_LLM_BASE_URL", "http://127.0.0.1:9000/v1")

    client = LLMClient.from_env("SAGE_PLANNER_LLM")

    assert client.model == "planner-model"
    assert client.base_url == "http://127.0.0.1:9000/v1"


def test_from_env_falls_back_to_shared_prefix(monkeypatch):
    monkeypatch.setenv("SAGE_LLM_MODEL", "shared-model")
    monkeypatch.delenv("SAGE_VERIFY_LLM_MODEL", raising=False)

    client = LLMClient.from_env("SAGE_VERIFY_LLM")

    assert client.model == "shared-model"


def test_warmup_from_env_uses_start_cmd_for_local_openai(monkeypatch):
    started = {"value": False}
    monkeypatch.setenv("SAGE_CHAT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("SAGE_CHAT_LLM_BASE_URL", "http://127.0.0.1:4000/v1")
    monkeypatch.setenv("SAGE_CHAT_LLM_START_CMD", "python -m demo.llm")

    def _fake_resolve(self, base_url: str, requested_model: str):
        raise LLMClientError("down")

    def _fake_popen(args, **kwargs):
        started["value"] = True
        class _Proc:
            pass
        return _Proc()

    monkeypatch.setattr(LLMClient, "_resolve_openai_model", _fake_resolve)
    monkeypatch.setattr("sage.llm.client.subprocess.Popen", _fake_popen)
    monkeypatch.setattr("sage.llm.client.time.sleep", lambda _: None)

    assert LLMClient.warmup_from_env("SAGE_CHAT_LLM") is True
    assert started["value"] is True


def test_warmup_from_env_skips_non_local_base_url(monkeypatch):
    monkeypatch.setenv("SAGE_CHAT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("SAGE_CHAT_LLM_BASE_URL", "https://api.example.com/v1")

    assert LLMClient.warmup_from_env("SAGE_CHAT_LLM") is False


def test_request_json_wraps_timeout(monkeypatch):
    client = LLMClient(timeout_sec=3)

    def _fake_urlopen(req, timeout=3):
        raise TimeoutError("timed out")

    monkeypatch.setattr("sage.llm.client.request.urlopen", _fake_urlopen)

    try:
        client._request_json("http://127.0.0.1:11434/api/chat", {"x": 1})
    except LLMClientError as exc:
        assert "timed out after 3s" in str(exc)
        return
    raise AssertionError("expected LLMClientError")
