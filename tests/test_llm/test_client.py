import requests

from sage.llm.client import LLMClient, LLMClientError


class _JSONResponse:
    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code
        self.text = ""

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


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

    def _unreachable_openai(base_url: str, requested_model: str):
        raise LLMClientError("down")

    monkeypatch.setattr(client, "_resolve_openai_model", _unreachable_openai)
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


def test_auto_candidates_start_with_scoped_instance_config(monkeypatch):
    monkeypatch.setenv("SAGE_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    monkeypatch.setenv("SAGE_LLM_MODEL", "shared-model")
    monkeypatch.setenv("SAGE_PLANNER_LLM_PROVIDER", "auto")
    monkeypatch.setenv("SAGE_PLANNER_LLM_BASE_URL", "https://planner.example/v1")
    monkeypatch.setenv("SAGE_PLANNER_LLM_MODEL", "planner-model")

    client = LLMClient.from_env("SAGE_PLANNER_LLM")

    assert client._candidate_configs()[0] == (
        "openai",
        "https://planner.example/v1",
        "planner-model",
    )


def test_from_env_falls_back_to_shared_prefix(monkeypatch):
    monkeypatch.setenv("SAGE_LLM_MODEL", "shared-model")
    monkeypatch.delenv("SAGE_VERIFY_LLM_MODEL", raising=False)

    client = LLMClient.from_env("SAGE_VERIFY_LLM")

    assert client.model == "shared-model"


def test_from_env_reads_role_specific_output_cap(monkeypatch):
    monkeypatch.setenv("SAGE_LLM_MAX_OUTPUT_TOKENS", "4096")
    monkeypatch.setenv("SAGE_VERIFY_LLM_MAX_OUTPUT_TOKENS", "768")

    client = LLMClient.from_env("SAGE_VERIFY_LLM")

    assert client.max_output_tokens == 768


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


def test_request_json_wraps_timeout():
    client = LLMClient(timeout_sec=3)

    class _TimeoutSession:
        def post(self, *args, **kwargs):
            raise requests.Timeout("timed out")

    client._session = _TimeoutSession()

    try:
        client._request_json("http://127.0.0.1:11434/api/chat", {"x": 1})
    except LLMClientError as exc:
        assert "timed out after 3s" in str(exc)
        return
    raise AssertionError("expected LLMClientError")


def test_request_get_json_sends_bearer_token():
    client = LLMClient(api_key="secret-token")
    captured = {"auth": None}

    class _Session:
        def get(self, url, *, headers, timeout, verify):
            captured["auth"] = headers.get("Authorization")
            return _JSONResponse({"data": []})

    client._session = _Session()

    payload = client._request_get_json("https://api.openai.com/v1/models")

    assert payload == {"data": []}
    assert captured["auth"] == "Bearer secret-token"


def test_request_json_reuses_session_and_sends_compact_utf8():
    client = LLMClient()
    calls = []

    class _Session:
        def post(self, url, *, data, headers, timeout, verify):
            calls.append({"url": url, "data": data, "headers": headers})
            return _JSONResponse({"ok": True})

    session = _Session()
    client._session = session

    assert client._request_json("https://api.example/v1", {"prompt": "한글", "value": 1}) == {"ok": True}
    assert client._request_json("https://api.example/v1", {"prompt": "두번째"}) == {"ok": True}

    assert client._session is session
    assert len(calls) == 2
    assert calls[0]["data"] == '{"prompt":"한글","value":1}'.encode("utf-8")
    assert b"\\u" not in calls[0]["data"]


def test_resolve_runtime_config_caches_success(monkeypatch):
    client = LLMClient(base_url="https://api.example/v1", model="model-a", provider="auto")
    calls = {"count": 0}

    def _resolve(base_url: str, requested_model: str):
        calls["count"] += 1
        return requested_model

    monkeypatch.setattr(client, "_resolve_openai_model", _resolve)

    assert client._resolve_runtime_config() == ("openai", "https://api.example/v1", "model-a")
    assert client._resolve_runtime_config() == ("openai", "https://api.example/v1", "model-a")
    assert calls["count"] == 1


def test_resolve_runtime_config_caches_failure_during_ttl(monkeypatch):
    client = LLMClient(
        base_url="https://api.example/v1",
        model="model-a",
        provider="auto",
        resolve_failure_ttl_sec=60,
    )
    calls = {"count": 0}
    monkeypatch.setattr(client, "_candidate_configs", lambda: [("openai", client.base_url, client.model)])

    def _resolve(base_url: str, requested_model: str):
        calls["count"] += 1
        raise LLMClientError("down")

    monkeypatch.setattr(client, "_resolve_openai_model", _resolve)

    for _ in range(2):
        try:
            client._resolve_runtime_config()
        except LLMClientError as exc:
            assert "down" in str(exc)
        else:
            raise AssertionError("expected LLMClientError")

    assert calls["count"] == 1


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
    assert captured["payload"]["max_output_tokens"] == 4096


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
    assert captured["payload"]["max_tokens"] == 4096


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
    assert captured["payload"]["max_tokens"] == 4096


def test_generate_ollama_json_uses_num_predict_output_cap(monkeypatch):
    client = LLMClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5-coder",
        provider="ollama",
        max_output_tokens=512,
    )
    captured = {}

    def _fake_request_json(url: str, payload: dict):
        captured["payload"] = payload
        return {"message": {"content": "{\"ok\": true}"}}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)

    assert client._generate_ollama_json("sys", "user") == {"ok": True}
    assert captured["payload"]["options"]["num_predict"] == 512


def test_non_positive_output_cap_is_omitted(monkeypatch):
    client = LLMClient(
        base_url="https://router.huggingface.co/v1",
        model="model-a",
        provider="openai",
        max_output_tokens=0,
    )
    captured = {}

    def _fake_request_json(url: str, payload: dict):
        captured["payload"] = payload
        return {"choices": [{"message": {"content": "ok"}}]}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)

    assert client._generate_openai_text("sys", "user") == "ok"
    assert "max_tokens" not in captured["payload"]


def test_generate_anthropic_json_uses_messages_api_and_api_key_header(monkeypatch):
    client = LLMClient(
        base_url="https://api.anthropic.com/v1",
        model="claude-sonnet-4-6",
        api_key="test-key",
        provider="anthropic",
    )
    captured = {}

    def _fake_request_json(url: str, payload: dict, headers=None):
        captured.update(url=url, payload=payload, headers=headers)
        return {"content": [{"type": "text", "text": '{"ok": true}'}], "usage": {"input_tokens": 2, "output_tokens": 1}}

    monkeypatch.setattr(client, "_request_json", _fake_request_json)

    assert client.generate_json("sys", "user") == {"ok": True}
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["headers"]["x-api-key"] == "test-key"
    assert captured["headers"]["anthropic-version"] == "2023-06-01"
    assert captured["payload"]["system"] == "sys"
