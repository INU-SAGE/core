from __future__ import annotations

from sage.core.candidate_triage import triage_candidates
from sage.llm.client import LLMClientError


def _point(url: str, param: str) -> dict:
    return {"url": url, "param": param, "location": "query", "method": "GET", "baseline_value": "1"}


def test_no_client_falls_back_to_untriaged_but_usable_entries():
    points = [_point("http://x/a?id=1", "id")]
    result = triage_candidates(points, client=None)
    assert result[0]["url"] == "http://x/a?id=1"
    assert result[0]["suspected_class"] == "Unknown"
    assert result[0]["priority"] == "medium"


def test_empty_input_returns_empty_without_calling_client():
    class _ExplodesIfCalled:
        def generate_json(self, system_prompt, user_prompt):
            raise AssertionError("should not be called for an empty candidate list")

    assert triage_candidates([], client=_ExplodesIfCalled()) == []


def test_annotates_each_point_from_llm_response_by_index():
    points = [_point("http://x/a?id=1", "id"), _point("http://x/b?name=1", "name")]

    class _StubLLM:
        def generate_json(self, system_prompt, user_prompt):
            return {
                "candidates": [
                    {"index": 1, "suspected_class": "SQLi", "priority": "high", "rationale": "looks like an id lookup"},
                    {"index": 0, "suspected_class": "XSS", "priority": "low", "rationale": "reflected in title"},
                ]
            }

    result = triage_candidates(points, client=_StubLLM())
    by_url = {r["url"]: r for r in result}
    assert by_url["http://x/a?id=1"]["suspected_class"] == "XSS"
    assert by_url["http://x/a?id=1"]["priority"] == "low"
    assert by_url["http://x/b?name=1"]["suspected_class"] == "SQLi"
    assert by_url["http://x/b?name=1"]["priority"] == "high"


def test_missing_index_gets_fallback_entry_not_dropped():
    points = [_point("http://x/a?id=1", "id"), _point("http://x/b?name=1", "name")]

    class _StubLLM:
        def generate_json(self, system_prompt, user_prompt):
            return {"candidates": [{"index": 0, "suspected_class": "SQLi", "priority": "high", "rationale": "r"}]}

    result = triage_candidates(points, client=_StubLLM())
    assert len(result) == 2
    assert result[1]["suspected_class"] == "Unknown"


def test_invalid_suspected_class_is_normalized_to_unknown():
    points = [_point("http://x/a?id=1", "id")]

    class _StubLLM:
        def generate_json(self, system_prompt, user_prompt):
            return {"candidates": [{"index": 0, "suspected_class": "not_a_real_class", "priority": "urgent!!", "rationale": "r"}]}

    result = triage_candidates(points, client=_StubLLM())
    assert result[0]["suspected_class"] == "Unknown"
    assert result[0]["priority"] == "medium"


def test_llm_error_falls_back_for_that_chunk_without_raising():
    points = [_point("http://x/a?id=1", "id")]

    class _FailingLLM:
        def generate_json(self, system_prompt, user_prompt):
            raise LLMClientError("boom")

    result = triage_candidates(points, client=_FailingLLM())
    assert len(result) == 1
    assert result[0]["suspected_class"] == "Unknown"


def test_large_candidate_list_is_chunked():
    points = [_point(f"http://x/a?id={i}", "id") for i in range(85)]
    seen_sizes = []

    class _StubLLM:
        def generate_json(self, system_prompt, user_prompt):
            import json
            payload = json.loads(user_prompt)
            n = len(payload["input_points"])
            seen_sizes.append(n)
            return {"candidates": [{"index": i, "suspected_class": "SQLi", "priority": "low", "rationale": "r"} for i in range(n)]}

    result = triage_candidates(points, client=_StubLLM())
    assert len(result) == 85
    assert seen_sizes == [40, 40, 5]
