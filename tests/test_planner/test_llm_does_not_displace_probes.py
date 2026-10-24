"""A confirming probe must survive the branch that takes the model's advice.

When the LLM suggests steps, the planner replaces the heuristic followups wholesale and keeps
only the auth forms and, conditionally, browser visits. The injection-probe families built into
`deterministic_probes` are passed in separately and survive. A probe pushed by a followup
builder was not: `xxe_probe` reaches the plan only that way, so it was the one confirming family
the model could displace simply by talking about the same surface.

Measured on one lab: the first held-out run scheduled `xxe_probe` on the form at POST /addbook
and confirmed both XmlEntityExpansion and XXE. A later run had the model name that endpoint -
"the strongest grounded candidate is XML external entity processing at POST /addbook" - and
post four hand-written entity payloads through `form_submit`, which carries no oracle. The
payloads were right and the run confirmed nothing, because only a probe can confirm.
"""

from __future__ import annotations

import json

from sage.core.planner import AdaptivePlannerSelfCorrection


def _plan(instruction: str, llm_steps: list[dict] | None):
    planner = AdaptivePlannerSelfCorrection()
    if llm_steps is not None:
        planner._llm_agent_next_steps = lambda *a, **k: list(llm_steps)  # type: ignore[method-assign]
    form = json.dumps({
        "action": "http://example.com/addbook", "method": "POST",
        "fields": ["xml"], "source_url": "http://example.com/addbook",
    })
    return planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com",
              "params": {"method": "GET", "url": "http://example.com/addbook"}},
        result={"exit_code": 0},
        observations=[{"type": "form", "value": form, "confidence": 0.9}],
        profile="exploit", completed_tools=set(), pending_tools=set(),
        scan_mode="balanced", instruction=instruction, force=True,
    )


_LLM_XXE_ADVICE = [{
    "tool": "form_submit",
    "target": "http://example.com",
    "params": {"action": "http://example.com/addbook", "method": "POST",
               "fields": {"xml": "<!DOCTYPE b [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><b>&e;</b>"}},
}]


def _tools(steps) -> list[str]:
    return [str(item.get("tool", "")) for item in steps]


def test_the_probe_is_scheduled_when_the_model_is_silent():
    assert "xxe_probe" in _tools(_plan("find issues", None))


def test_the_probe_survives_when_the_model_names_the_same_surface():
    """The regression: the model's oracle-free submission used to replace it."""
    steps = _plan("find issues", _LLM_XXE_ADVICE)
    assert "xxe_probe" in _tools(steps), _tools(steps)


def test_the_models_own_step_is_still_planned():
    """Preserving the probe must not drop the advice it arrived with."""
    steps = _plan("find issues", _LLM_XXE_ADVICE)
    assert "form_submit" in _tools(steps), _tools(steps)
