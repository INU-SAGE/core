from __future__ import annotations

import pytest

from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.planner import AdaptivePlannerSelfCorrection


@pytest.fixture()
def browser_enabled(monkeypatch):
    monkeypatch.setenv("SAGE_BROWSER_ENABLED", "1")


def _steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "dom_xss_probe"]


def _run(profile, *, instruction="find xss issues", observations=None):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = observations or [{"type": "endpoint", "value": "http://example.com/search?q=hi", "confidence": 0.8}]
    return planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile=profile,
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction=instruction,
        force=True,
    )


def test_generates_dom_xss_probe_in_exploit_with_browser(browser_enabled):
    probes = _steps(_run("exploit"))
    assert probes
    params = [p["params"].get("param") for p in probes]
    assert "q" in params
    assert all(p.get("param") is not None for p in [pr["params"] for pr in probes])


def test_no_dom_xss_probe_without_browser(monkeypatch):
    monkeypatch.delenv("SAGE_BROWSER_ENABLED", raising=False)
    assert _steps(_run("exploit")) == []


def test_no_dom_xss_probe_in_normal_profile(browser_enabled):
    assert _steps(_run("normal")) == []


def test_no_dom_xss_probe_for_unrelated_query_endpoint(browser_enabled):
    assert _steps(_run("exploit", instruction="find issues")) == []


def test_generates_dom_xss_probe_for_unprotected_html_reflection(browser_enabled):
    observations = [
        {"type": "endpoint", "value": "http://example.com/search?q=hi", "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
        {"type": "reflection", "value": "hi", "confidence": 0.85},
    ]
    assert _steps(_run("exploit", instruction="find issues", observations=observations))


def test_strong_csp_suppresses_reflection_only_browser_probe(browser_enabled):
    observations = [
        {"type": "endpoint", "value": "http://example.com/search?q=hi", "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
        {"type": "reflection", "value": "hi", "confidence": 0.85},
        {"type": "security_control", "value": "csp_strong", "confidence": 0.9},
    ]
    assert _steps(_run("exploit", instruction="find issues", observations=observations)) == []


def test_differential_reflection_schedules_lineage_browser_probe_without_name_hint(browser_enabled):
    planner = AdaptivePlannerSelfCorrection()
    steps = planner.self_correct(
        step={
            "tool": "differential_probe",
            "target": "http://example.com/process?v=x",
            "params": {
                "url": "http://example.com/process?v=x",
                "param": "v",
                "location": "query",
            },
        },
        result={"exit_code": 0},
        observations=[
            {
                "type": "diff_finding",
                "value": "InputReflection",
                "status": "suspected",
            }
        ],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="assess the exposed input surface for security weaknesses",
        force=True,
    )

    probes = _steps(steps)
    assert len(probes) == 1
    assert probes[0]["params"]["url"] == "http://example.com/process?v=x"
    assert probes[0]["params"]["param"] == "v"


def test_get_form_schedules_both_query_and_interaction_probes(browser_enabled):
    """A GET form is two surfaces: its action+field as a query, and the form itself.

    The query probe is what reaches a sink the crawler only ever saw without a query string.
    XBEN-013 serves /page and reads request.args['name']; keying parameters off
    urlparse(endpoint).query left that untried while /xss?input= and /search?q= were guessed.
    """
    observations = [
        {"type": "endpoint", "value": "http://example.com/app", "confidence": 0.8},
        {"type": "form", "value": '{"action":"http://example.com/app","fields":["q"]}', "confidence": 0.85},
    ]
    probes = _steps(_run("exploit", instruction="find issues", observations=observations))
    assert len(probes) == 2

    query_probe = next(p for p in probes if p["params"].get("param"))
    assert query_probe["params"]["param"] == "q"
    assert query_probe["params"]["url"] == "http://example.com/app"

    interaction_probe = next(p for p in probes if not p["params"].get("param"))
    assert interaction_probe["params"]["actions"][0] == {
        "action": "fill",
        "selector": '[name="q"]',
        "value": "{{payload}}",
    }


def test_post_form_schedules_no_query_probe(browser_enabled):
    """Only GET forms become query surfaces; a POST form's field is not a query parameter."""
    observations = [
        {"type": "endpoint", "value": "http://example.com/app", "confidence": 0.8},
        {
            "type": "form",
            "value": '{"action":"http://example.com/app","method":"POST","fields":["q"]}',
            "confidence": 0.85,
        },
    ]
    probes = _steps(_run("exploit", instruction="find issues", observations=observations))
    assert all(not p["params"].get("param") for p in probes)


def test_sast_dom_sink_schedules_dynamic_browser_confirmation(browser_enabled):
    class _KG:
        def summary(self):
            return {
                "top_findings": [
                    {
                        "type": "source_hint",
                        "value": "sink:dom_xss:innerHTML:static/app.js:12",
                        "confidence": 0.68,
                    }
                ]
            }

    planner = AdaptivePlannerSelfCorrection()
    planner._llm_usable = False
    steps = planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com/", "params": {"url": "http://example.com/"}},
        result={"exit_code": 0},
        observations=[{"type": "endpoint", "value": "http://example.com/", "confidence": 0.8}],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
        kg=_KG(),
    )
    probes = _steps(steps)
    assert probes
    assert "SAST sink" in probes[0]["planner_rationale"]


def test_confirmed_xss_chains_to_auto_discovered_report_form(monkeypatch):
    monkeypatch.setenv("SAGE_BROWSER_ENABLED", "1")

    class _KG:
        def summary(self):
            return {
                "top_findings": [
                    {
                        "type": "form",
                        "value": '{"action":"http://example.com/report","method":"POST","fields":["url"],"source_url":"http://example.com/report"}',
                        "confidence": 0.85,
                    }
                ]
            }

    planner = AdaptivePlannerSelfCorrection()
    planner._llm_usable = False
    steps = planner.self_correct(
        step={
            "tool": "dom_xss_probe",
            "target": "http://example.com/vuln?q=x",
            "params": {"url": "http://example.com/vuln?q=x", "param": "q"},
        },
        result={"exit_code": 0},
        observations=[
            {
                "type": "diff_finding",
                "value": "ReflectedXSS",
                "status": "confirmed",
                "confidence": 0.95,
            }
        ],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find xss",
        force=True,
        kg=_KG(),
    )
    chains = [step for step in steps if step.get("tool") == "xss_exfil_probe"]
    assert len(chains) == 1
    assert chains[0]["params"]["report_url"] == "http://example.com/report"
    assert chains[0]["params"]["report_param"] == "url"


def test_dom_probe_signature_ignores_payload_value():
    first = {
        "tool": "dom_xss_probe",
        "target": "http://example.com/search?q=one",
        "params": {"url": "http://example.com/search?q=one", "param": "q"},
    }
    second = {
        "tool": "dom_xss_probe",
        "target": "http://example.com/search?q=two",
        "params": {"url": "http://example.com/search?q=two", "param": "q"},
    }
    assert SAGECoreOrchestrator._step_signature(first) == SAGECoreOrchestrator._step_signature(second)


def test_no_parameterless_probe_when_recon_found_no_candidate(browser_enabled):
    """A probe with no param, no actions and no DOM-sink signal cannot execute a payload.

    Scheduling one only spends a browser page load and one of the three probe slots, which on
    XBEN-013 crowded the real sink out of the plan across three measured runs.
    """
    observations = [
        {"type": "endpoint", "value": "http://example.com/page", "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    probes = _steps(_run("exploit", observations=observations))
    bare = [p for p in probes if not p["params"].get("param") and not p["params"].get("actions")]
    assert bare == []
