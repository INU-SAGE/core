from __future__ import annotations

from sage.core.response_evidence import canonical_body, json_diff_summary


def test_canonical_json_removes_only_known_volatile_fields():
    first = canonical_body('{"email":"a@example.test","timestamp":"one","requestId":"a"}', "application/json")
    second = canonical_body('{"requestId":"b","timestamp":"two","email":"a@example.test"}', "application/json")
    assert first.sha256 == second.sha256
    assert first.kind == "json"
    assert set(first.volatile_paths) == {"requestId", "timestamp"}


def test_json_diff_reports_paths_without_copying_values():
    summary = json_diff_summary(
        '{"profile":{"email":"alice@example.test","name":"Alice"}}',
        '{"profile":{"email":"alice@example.test","name":"Bob"}}',
    )
    assert summary["changed_paths"] == [{"path": "profile.name", "change": "changed"}]
    assert summary["matching_sensitive_paths"] == ["profile.email"]
    assert "alice@example.test" not in str(summary)
