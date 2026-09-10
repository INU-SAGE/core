from sage.memory.evidence_store import EvidenceStore
from sage.memory.evidence_store import redact_sensitive_text


def test_redact_sensitive_text_removes_basic_authorization_value():
    redacted = redact_sensitive_text("Authorization: Basic dXNlcjpwYXNzd29yZA==")

    assert redacted == "Authorization: Basic [REDACTED]"


def test_evidence_store_adds_ledger_fields():
    store = EvidenceStore()
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"runner": "local", "exit_code": 0, "stdout": "ok", "stderr": ""}
    observations = [{"type": "service", "value": "nginx", "confidence": 0.75}]

    store.add(step, result, observations)
    item = store.to_list()[0]
    assert item["evidence_id"].startswith("evi-")
    assert item["runner"] == "local"
    assert item["exit_code"] == 0
    assert len(item["observations"]) == 1


def test_evidence_store_redacts_sensitive_stdout_and_stderr():
    store = EvidenceStore()
    store.add(
        {"tool": "http_request", "target": "http://example.com", "params": {}},
        {
            "runner": "builtin",
            "exit_code": 0,
            "stdout": "Authorization: Bearer abcdefghijklmnop\npassword=supersecret\nflag{demo}",
            "stderr": "api_key=1234567890abcdef",
        },
        [{"type": "secret", "value": "flag{demo}", "confidence": 0.9}],
    )

    item = store.to_list()[0]
    assert "abcdefghijklmnop" not in item["stdout"]
    assert "supersecret" not in item["stdout"]
    assert "flag{demo}" not in item["stdout"]
    assert "1234567890abcdef" not in item["stderr"]
    assert item["observations"][0]["value"] == "flag{demo}"


def test_evidence_store_redacts_sensitive_values_inside_structured_proof():
    store = EvidenceStore()
    store.add(
        {"tool": "probe", "target": "http://example.com"},
        {
            "runner": "builtin",
            "exit_code": 0,
            "poc_evidence": {
                "request": {
                    "headers": {"Authorization": "Bearer secret-token", "Cookie": "sid=secret"},
                    "body": {"password": "supersecret", "name": "safe", "token_count": 12},
                }
            },
        },
        [],
    )

    request = store.to_list()[0]["poc_evidence"]["request"]
    assert request["headers"]["Authorization"] == "[REDACTED]"
    assert request["headers"]["Cookie"] == "[REDACTED]"
    assert request["body"]["password"] == "[REDACTED]"
    assert request["body"]["name"] == "safe"
    assert request["body"]["token_count"] == 12
