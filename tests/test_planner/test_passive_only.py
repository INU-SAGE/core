from __future__ import annotations

import pytest

from sage.core.planner import AdaptivePlannerSelfCorrection

_ACTIVE_PROBES = {
    "differential_probe",
    "oob_probe",
    "misconfig_probe",
    "authz_probe",
    "dom_xss_probe",
    "ssti_probe",
    "nosqli_probe",
    "xss_exfil_probe",
}


def _run(monkeypatch, passive_only: bool):
    if passive_only:
        monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    else:
        monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    monkeypatch.setenv("SAGE_AUTHZ_ENABLED", "1")
    monkeypatch.setenv("SAGE_BROWSER_ENABLED", "1")
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/item?id=7", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )
    return {s.get("tool") for s in steps}


def test_full_mode_generates_active_probes(monkeypatch):
    tools = _run(monkeypatch, passive_only=False)
    assert tools & _ACTIVE_PROBES  # at least some active probes are planned


def test_passive_only_generates_no_active_probes(monkeypatch):
    tools = _run(monkeypatch, passive_only=True)
    assert not (tools & _ACTIVE_PROBES)  # every active channel disabled


def test_passive_only_preserves_injection_points_instead_of_discarding(monkeypatch):
    # Regression: passive-only used to just drop discovered injection points on the floor
    # (inj_points = []) with nothing recording that they existed. A later batch-triage /
    # selective-verification pass needs them preserved on the planner instance.
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    monkeypatch.setenv("SAGE_AUTHZ_ENABLED", "1")
    monkeypatch.setenv("SAGE_BROWSER_ENABLED", "1")
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/item?id=7", "confidence": 0.8}]
    planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )
    assert planner.pending_candidates
    assert any(p["url"] == "http://example.com/item?id=7" for p in planner.pending_candidates)


def test_passive_only_disables_mass_assignment_registration_probe(monkeypatch):
    # Regression: mass_assignment_probe (self-register + test privilege escalation on create)
    # is scheduled from a separate heuristic path (registration-endpoint discovery) that never
    # checked passive_only at all, even though it already had the flag available as a
    # parameter - the flag looked complete but mass-assignment probing still cost real requests.
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    monkeypatch.setenv("SAGE_AUTHZ_ENABLED", "1")
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/register", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert not any(s.get("tool") == "mass_assignment_probe" for s in steps)


def test_registration_endpoint_without_observed_json_does_not_guess_body(monkeypatch):
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/register", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert not any(s.get("tool") == "mass_assignment_probe" for s in steps)


def test_browser_form_observation_does_not_invent_q_submission(monkeypatch):
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "browser_visit", "target": "http://example.com/login", "params": {"url": "http://example.com/login"}}
    observations = [{"type": "form", "value": '{"action":"http://example.com/login","method":"POST","fields":["username","password"]}'}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert not any(s.get("tool") == "form_submit" and s.get("params", {}).get("fields") == {"q": "<sage-browser>"} for s in steps)
    assert any(s.get("tool") == "form_submit" and set(s.get("params", {}).get("fields", {})) == {"username", "password"} for s in steps)


def test_auth_form_does_not_schedule_single_field_xxe_probe(monkeypatch):
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "form_submit", "target": "http://example.com/register", "params": {"method": "POST"}}
    observations = [{"type": "form", "value": '{"action":"http://example.com/register","method":"POST","fields":["username","password"]}'}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert not any(s.get("tool") == "xxe_probe" and s.get("params", {}).get("field") == "username" for s in steps)


def test_passive_only_skips_llm_free_form_suggestion_call_entirely(monkeypatch):
    # Real bug found live: the LLM planner can invent a payload-shaped marker inside an
    # otherwise-ordinary http_request suggestion (not just a recognizable active-probe tool
    # name) that no after-the-fact denylist reliably catches. So under --passive-only, the
    # call to _llm_agent_next_steps must never happen at all - not just have its output
    # filtered - which is also what makes --triage-with-llm safe to add elsewhere.
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    calls = []

    class _StubLLM:
        def generate_json(self, system_prompt, user_prompt):
            calls.append(1)
            return {
                "rationale": "try a differential probe",
                "next_steps": [
                    {"tool": "differential_probe", "target": "http://example.com", "params": {"url": "http://example.com", "param": "q", "location": "query"}},
                    {"tool": "http_request", "target": "http://example.com", "params": {"url": "http://example.com/other?SAGE_REFLECT_7f3a=1"}},
                ],
            }

    planner = AdaptivePlannerSelfCorrection(llm=_StubLLM())
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=[], profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert calls == []
    assert not any(s.get("tool") == "differential_probe" for s in steps)
    assert not any("SAGE_REFLECT_7f3a" in str(s) for s in steps)


def test_passive_only_disables_endpoint_validation_followups(monkeypatch):
    # Real bug found live: WebFollowupBuilder.endpoint_validation_followups builds active
    # payloads (SQLi boolean injection, SSTI marker, etc.) directly into plain http_request
    # steps for any endpoint whose path merely contains a hint word like "sqli"/"ssti" -
    # entirely independent of the injection-points/build_injection_probe_steps path, and it
    # never checked passive_only at all.
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/vuln/sqli", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert not any(
        "OR '1'='1" in str(s.get("params", {}).get("q", "")) for s in steps
    )


def test_passive_only_disables_query_and_form_payload_variants(monkeypatch):
    # Real bug found live against Juice Shop: query_payload_variants()/form_payload_variants()
    # inject active payloads (SAGE_REFLECT_7x7 reflection marker, "' OR '1'='1" boolean SQLi)
    # into a plain http_request/form_submit step for ANY discovered endpoint/form with a
    # searchable-looking field - gated only on active_validation, never on passive_only.
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/rest/products/search?q=Apple", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    payload_values = [str(s.get("params", {}).get("q", "")) for s in steps]
    assert not any("SAGE_REFLECT_7x7" in v or "OR '1'='1" in v for v in payload_values)


def test_pending_candidates_deduplicate_across_repeated_calls(monkeypatch):
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/item?id=7", "confidence": 0.8}]
    for _ in range(2):
        planner.self_correct(
            step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
            completed_tools=set(), pending_tools=set(), scan_mode="balanced",
            instruction="find issues", force=True,
        )
    matching = [p for p in planner.pending_candidates if p["url"] == "http://example.com/item?id=7"]
    assert len(matching) == 1
