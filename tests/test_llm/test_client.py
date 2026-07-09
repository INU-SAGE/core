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


def test_extract_json_object_wraps_invalid_json_error():
    try:
        LLMClient._extract_json_object('{"ok": true "value": 1}')
    except LLMClientError as exc:
        assert "invalid JSON" in str(exc)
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
    monkeypatch.setattr(client, "_resolve_ollama_model", lambda base_url, requested_model: "llama3.1")

    provider, base_url, model = client._resolve_runtime_config()

    assert provider == "ollama"
    assert base_url == "http://127.0.0.1:11434"
    assert model == "llama3.1"


def test_resolve_ollama_model_keeps_explicit_missing_model(monkeypatch):
    client = LLMClient(base_url="http://127.0.0.1:11434", model="hf.co/user/model:Q6_K")

    monkeypatch.setattr(client, "_request_get_json", lambda url: {"models": [{"name": "qwen2.5-coder:14b"}]})

    assert client._resolve_ollama_model(client.base_url, client.model) == "hf.co/user/model:Q6_K"


def test_resolve_ollama_model_autoselects_when_no_model_requested(monkeypatch):
    client = LLMClient(base_url="http://127.0.0.1:11434", model="")

    monkeypatch.setattr(client, "_request_get_json", lambda url: {"models": [{"name": "qwen2.5-coder:14b"}]})

    assert client._resolve_ollama_model(client.base_url, client.model) == "qwen2.5-coder:14b"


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


def test_request_get_json_sends_bearer_token(monkeypatch):
    client = LLMClient(api_key="secret-token")
    captured = {"auth": None}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return b'{"data":[]}'

    def _fake_urlopen(req, timeout=5):
        captured["auth"] = req.headers.get("Authorization")
        return _Resp()

    monkeypatch.setattr("sage.llm.client.request.urlopen", _fake_urlopen)

    payload = client._request_get_json("https://api.openai.com/v1/models")

    assert payload == {"data": []}
    assert captured["auth"] == "Bearer secret-token"


def test_resolve_openai_model_skips_probe_for_anthropic_compat(monkeypatch):
    client = LLMClient(base_url="https://api.anthropic.com/v1/", model="claude-sonnet-4-20250514")

    def _fail(*args, **kwargs):
        raise AssertionError("probe should not run for anthropic compatibility base url")

    monkeypatch.setattr(client, "_request_get_json", _fail)

    assert client._resolve_openai_model(client.base_url, client.model) == "claude-sonnet-4-20250514"


def test_resolve_openai_model_skips_probe_for_huggingface_router(monkeypatch):
    client = LLMClient(
        base_url="https://router.huggingface.co/v1",
        model="Qwen/Qwen3-Coder-480B-A35B-Instruct:cerebras",
    )

    def _fail(*args, **kwargs):
        raise AssertionError("probe should not run for huggingface router base url")

    monkeypatch.setattr(client, "_request_get_json", _fail)

    assert client._resolve_openai_model(client.base_url, client.model) == "Qwen/Qwen3-Coder-480B-A35B-Instruct:cerebras"


def test_generate_openai_json_omits_response_format_for_anthropic_compat(monkeypatch):
    client = LLMClient(base_url="https://api.anthropic.com/v1/", model="claude-sonnet-4-20250514")
    captured = {}

    def _fake_request_json(url: str, payload: dict):
        captured["payload"] = payload
        return {"choices": [{"message": {"content": "{\"ok\": true}"}}]}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)

    result = client._generate_openai_json("sys", "user")

    assert result == {"ok": True}
    assert "response_format" not in captured["payload"]


def test_generate_json_uses_responses_api_for_gpt5_family(monkeypatch):
    client = LLMClient(base_url="https://api.openai.com/v1", model="gpt-5.1-codex-mini", provider="openai")
    captured = {"url": None, "payload": None}

    def _fake_request_json(url: str, payload: dict):
        captured["url"] = url
        captured["payload"] = payload
        return {"output": [{"content": [{"type": "output_text", "text": "{\"ok\": true}"}]}]}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)
    monkeypatch.setattr(client, "_resolve_runtime_config", lambda: ("openai", "https://api.openai.com/v1", "gpt-5.1-codex-mini"))

    result = client.generate_json("sys", "user")

    assert result == {"ok": True}
    assert captured["url"] == "https://api.openai.com/v1/responses"
    assert captured["payload"]["model"] == "gpt-5.1-codex-mini"
    assert "messages" not in captured["payload"]
    assert "input" in captured["payload"]
    assert "temperature" not in captured["payload"]


def test_generate_json_uses_chat_completions_for_huggingface_router(monkeypatch):
    client = LLMClient(
        base_url="https://router.huggingface.co/v1",
        model="Qwen/Qwen3-Coder-480B-A35B-Instruct:cerebras",
        provider="openai",
    )
    captured = {"url": None, "payload": None}

    def _fake_request_json(url: str, payload: dict):
        captured["url"] = url
        captured["payload"] = payload
        return {"choices": [{"message": {"content": "{\"ok\": true}"}}]}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)
    monkeypatch.setattr(
        client,
        "_resolve_runtime_config",
        lambda: ("openai", "https://router.huggingface.co/v1", "Qwen/Qwen3-Coder-480B-A35B-Instruct:cerebras"),
    )

    result = client.generate_json("sys", "user")

    assert result == {"ok": True}
    assert captured["url"] == "https://router.huggingface.co/v1/chat/completions"
    assert captured["payload"]["model"] == "Qwen/Qwen3-Coder-480B-A35B-Instruct:cerebras"
    assert "messages" in captured["payload"]
    assert "input" not in captured["payload"]


def test_generate_text_uses_responses_output_text_when_available(monkeypatch):
    client = LLMClient(base_url="https://api.openai.com/v1", model="gpt-5.1-codex-mini", provider="openai")

    monkeypatch.setattr(
        client,
        "_request_json",
        lambda url, payload: {"output": [{"content": [{"type": "output_text", "text": "hello"}]}]},
    )
    monkeypatch.setattr(client, "_resolve_runtime_config", lambda: ("openai", "https://api.openai.com/v1", "gpt-5.1-codex-mini"))

    result = client.generate_text("sys", "user")

    assert result == "hello"


def test_generate_openai_json_keeps_temperature_for_anthropic_compat(monkeypatch):
    client = LLMClient(base_url="https://api.anthropic.com/v1/", model="claude-sonnet-4-6")
    captured = {}

    def _fake_request_json(url: str, payload: dict):
        captured["payload"] = payload
        return {"choices": [{"message": {"content": "{\"ok\": true}"}}]}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)

    result = client._generate_openai_json("sys", "user")

    assert result == {"ok": True}
    assert captured["payload"]["temperature"] == 0.1
