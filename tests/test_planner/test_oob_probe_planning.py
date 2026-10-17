from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _oob_steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "oob_probe"]


def _run(profile, endpoint="http://example.com/fetch?url=http://a"):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": endpoint, "confidence": 0.8}]
    return planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile=profile,
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )


def test_exploit_profile_generates_oob_probe_for_urlish_param():
    probes = _oob_steps(_run("exploit"))
    assert probes, "expected an oob_probe step under the exploit profile"
    params = probes[0]["params"]
    assert params["param"] == "url"
    assert "ssrf" in params["families"] and "rce" in params["families"]


def test_normal_profile_does_not_generate_oob_probe():
    # OOB injection is high-risk -> exploit-only (matches the policy gate).
    assert _oob_steps(_run("normal")) == []


def test_no_oob_probe_without_query_params():
    assert _oob_steps(_run("exploit", endpoint="http://example.com/about")) == []


def test_xml_endpoint_schedules_raw_xxe_probe_only_in_exploit_profile():
    probes = _oob_steps(_run("exploit", endpoint="http://example.com/soap_service"))
    assert any(
        step["params"]["location"] == "raw"
        and step["params"]["families"] == ["xxe"]
        and step["params"]["method"] == "POST"
        for step in probes
    )
    assert _oob_steps(_run("normal", endpoint="http://example.com/soap_service")) == []


def test_planner_prompt_adapts_after_shell_syntax_rejection():
    prompts = []

    class _LLM:
        def generate_json(self, system_prompt, user_prompt):
            prompts.append(system_prompt)
            return {"rationale": "", "next_steps": []}

    planner = AdaptivePlannerSelfCorrection(llm=_LLM())
    planner.self_correct(
        step={"tool": "form_submit", "target": "http://example.com/check"},
        result={"exit_code": 0, "stdout": "HTTP 400 Invalid service name"},
        observations=[{"type": "http_status", "value": "400"}],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )
    assert prompts
    assert "parsed as separate arguments or options" in prompts[0]
    assert "never assume a specific command wrapper" in prompts[0]
