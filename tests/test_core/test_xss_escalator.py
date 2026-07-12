from __future__ import annotations

from sage.core.xss_escalator import classify_reflection_context, escalate_xss_payloads

M = "window.__X='t'"


def test_classify_contexts():
    assert classify_reflection_context('<script>var q="MARK";</script>', "MARK") == "js_double_string"
    assert classify_reflection_context("<script>var q='MARK';</script>", "MARK") == "js_single_string"
    assert classify_reflection_context('<input value="MARK">', "MARK") == "attribute_double"
    assert classify_reflection_context("<input value='MARK'>", "MARK") == "attribute_single"
    assert classify_reflection_context("<!-- MARK -->", "MARK") == "html_comment"
    assert classify_reflection_context("<div>MARK</div>", "MARK") == "html_text"
    assert classify_reflection_context("nothing here", "MARK") == "unknown"


def test_heuristic_payloads_are_context_specific_and_carry_marker():
    js = escalate_xss_payloads("js_double_string", M)
    assert any(p.startswith('";') for p in js)  # breaks out of the JS string
    assert all(M in p for p in js)

    attr = escalate_xss_payloads("attribute_double", M)
    assert any(p.startswith('">') for p in attr)  # breaks out of the quoted attribute
    assert all(M in p for p in attr)


def test_llm_payloads_used_when_valid():
    class _LLM:
        def generate_json(self, system, user):
            return {"payloads": [f'";{M};//custom-llm', "no-marker-drop-me"]}

    out = escalate_xss_payloads("js_double_string", M, llm=_LLM())
    assert f'";{M};//custom-llm' in out
    assert "no-marker-drop-me" not in out  # dropped: doesn't carry the detectable marker


def test_llm_error_falls_back_to_heuristic():
    class _Boom:
        def generate_json(self, system, user):
            raise RuntimeError("llm down")

    out = escalate_xss_payloads("attribute_double", M, llm=_Boom())
    assert out and all(M in p for p in out)  # heuristic still returned


def test_llm_empty_falls_back_to_heuristic():
    class _Empty:
        def generate_json(self, system, user):
            return {"payloads": []}

    out = escalate_xss_payloads("js_single_string", M, llm=_Empty())
    assert out and all(M in p for p in out)
