from __future__ import annotations

import json

from sage.llm.prompt_safety import dumps_safe_json, redact_for_llm


def test_redact_for_llm_removes_nested_credentials_and_bounds_text():
    payload = {
        "target": "https://example.com/?access_token=query-secret-value",
        "headers": {
            "Authorization": "Bearer bearer-secret-value",
            "Cookie": "sessionid=cookie-secret-value",
        },
        "password": "plain-secret-value",
        "token": "generic-token-value",
        "stdout": "Basic dXNlcjpwYXNzd29yZA==\n" + ("x" * 50),
    }

    redacted = redact_for_llm(payload, text_limit=32)
    serialized = json.dumps(redacted)

    assert "query-secret-value" not in serialized
    assert "bearer-secret-value" not in serialized
    assert "cookie-secret-value" not in serialized
    assert "plain-secret-value" not in serialized
    assert "generic-token-value" not in serialized
    assert "dXNlcjpwYXNzd29yZA==" not in serialized
    assert redacted["headers"]["Authorization"] == "[REDACTED]"
    assert redacted["password"] == "[REDACTED]"
    assert len(redacted["stdout"]) <= 32


def test_redact_for_llm_preserves_run_scoped_oob_token():
    payload = {"type": "oob_probe", "token": "sage-oob-123", "callback": "https://listener.invalid/"}

    assert redact_for_llm(payload)["token"] == "sage-oob-123"


def test_dumps_safe_json_redacts_before_serialization():
    rendered = dumps_safe_json({"api_key": "never-send-this", "value": "safe-marker"})

    assert "never-send-this" not in rendered
    assert "safe-marker" in rendered


def test_dumps_safe_json_allows_explicit_depth_without_weakening_redaction():
    value = {"outer": {"middle": {"proof": {"baseline": 200, "token": "secret-value"}}}}

    rendered = dumps_safe_json(value, max_depth=6)

    assert '"baseline": 200' in rendered
    assert "secret-value" not in rendered
