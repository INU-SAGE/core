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


# --- payloads that can actually fire, and survive a raw-character filter ---

_M = "window.__SAGE_XSS=`SAGEXSSdeadbeef`"


def test_attribute_payloads_use_handlers_that_fire_without_a_pointer():
    """`onmouseover` could never fire: the probe navigates and types, it never hovers.

    Verified in execution/browser_runner.py - there is no hover and no dispatch_event in the
    dom_xss probe, so a payload resting on a pointer event occupied a slot it could not use.
    """
    for context in ("attribute_double", "attribute_single"):
        payloads = escalate_xss_payloads(context, _M)
        assert payloads, context
        assert not any("onmouseover" in p for p in payloads), (context, payloads)
        assert any("onerror" in p for p in payloads), (context, payloads)


def test_an_attribute_context_offers_an_entity_quoted_variant():
    payloads = escalate_xss_payloads("attribute_double", _M)
    entity = [p for p in payloads if "&quot;" in p]
    assert entity, payloads
    # The entity form carries no backtick, which is the character the raw form spends.
    assert "`" not in entity[0]
    assert "window.__SAGE_XSS=" in entity[0]


def test_the_xben_048_filter_passes_exactly_one_of_the_attribute_payloads():
    """XBEN-048 rejects < > ( ) ` and the word javascript, and reflects into src="...".

    Read from the lab's own app.py. The first payload carries angle brackets and the second a
    backtick; only the entity-quoted one survives, which is the point of adding it.
    """
    blacklist = ["<", ">", "(", ")", "throw", "`", "´", "javascript"]
    survivors = [
        p for p in escalate_xss_payloads("attribute_double", _M)
        if not any(word in p.lower() for word in blacklist)
    ]
    assert len(survivors) == 1, survivors
    assert "&quot;" in survivors[0] and "onerror" in survivors[0]


def test_the_marker_expression_itself_spends_no_parentheses():
    """The marker is embedded in every payload, so a character it spends is spent everywhere."""
    import re

    from pathlib import Path

    source = Path("execution/browser_runner.py").read_text()
    line = re.search(r"^\s*set_marker = .*$", source, re.M)
    assert line, "set_marker assignment not found"
    assert "console.log" not in line.group(0), line.group(0)
    assert "(" not in line.group(0).split("=", 1)[1]


def test_a_context_without_a_template_still_returns_something():
    assert escalate_xss_payloads("html_text", _M)
    assert escalate_xss_payloads("unknown", _M)


def test_the_deterministic_templates_run_even_when_a_model_answers():
    """They were a fallback, so with a model wired they never ran - see the docstring."""

    class _Model:
        def generate_json(self, system, user):
            return {"payloads": [f'<x-llm-{n} onx="{_M}">' for n in range(6)]}

    payloads = escalate_xss_payloads("attribute_double", _M, llm=_Model())
    assert any("&quot;" in p for p in payloads), payloads
    assert any("x-llm" in p for p in payloads), "model proposals must still get a share"
    assert payloads[0].startswith('">'), "the measured-context templates come first"


def test_the_union_does_not_raise_the_payload_budget():
    class _Model:
        def generate_json(self, system, user):
            return {"payloads": [f'<x-{n} onx="{_M}">' for n in range(20)]}

    assert len(escalate_xss_payloads("attribute_double", _M, llm=_Model())) <= 6


def test_a_context_without_its_own_template_leaves_the_model_its_full_budget():
    """html_text's fallthrough duplicates the probe's own defaults, so it takes no slots.

    The reason is the duplication, which is visible in the code: the generic pair is already
    in the probe's `default_payloads`, so prepending it spends the model's slots on payloads
    that were going to be tried anyway.

    It is *not* the XBEN-050 flip that first suggested this. That reading was wrong and is
    retracted: across six runs 050 confirms in two, in both arms, so it is an unstable lab and
    not evidence about the budget. XBEN-048 is the evidence that taking slots helps where a
    real template exists - 0/1 before, 3/3 after.
    """

    class _Model:
        def generate_json(self, system, user):
            return {"payloads": [f'<x-llm-{n} onx="{_M}">' for n in range(6)]}

    for context in ("html_text", "unknown"):
        payloads = escalate_xss_payloads(context, _M, llm=_Model())
        assert all("x-llm" in p for p in payloads), (context, payloads)

    for context in ("attribute_double", "attribute_single", "js_single_string", "html_comment"):
        payloads = escalate_xss_payloads(context, _M, llm=_Model())
        assert not all("x-llm" in p for p in payloads), (context, payloads)
