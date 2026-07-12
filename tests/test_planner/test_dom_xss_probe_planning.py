from __future__ import annotations

import pytest

from sage.core.planner import AdaptivePlannerSelfCorrection


@pytest.fixture()
def browser_enabled(monkeypatch):
    monkeypatch.setenv("SAGE_BROWSER_ENABLED", "1")


def _steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "dom_xss_probe"]


def _run(profile):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/search?q=hi", "confidence": 0.8}]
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


def test_generates_dom_xss_probe_in_exploit_with_browser(browser_enabled):
    probes = _steps(_run("exploit"))
    assert probes
    params = [p["params"].get("param") for p in probes]
    # A URL-mode probe on the reflected 'q' param and a form-mode probe (no param) on the root.
    assert "q" in params
    assert any(p.get("param") is None for p in [pr["params"] for pr in probes])


def test_no_dom_xss_probe_without_browser(monkeypatch):
    monkeypatch.delenv("SAGE_BROWSER_ENABLED", raising=False)
    assert _steps(_run("exploit")) == []


def test_no_dom_xss_probe_in_normal_profile(browser_enabled):
    assert _steps(_run("normal")) == []
