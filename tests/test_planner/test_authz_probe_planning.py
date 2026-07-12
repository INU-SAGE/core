from __future__ import annotations

import pytest

from sage.core.planner import AdaptivePlannerSelfCorrection


@pytest.fixture()
def authz_enabled(monkeypatch):
    monkeypatch.setenv("SAGE_AUTHZ_ENABLED", "1")


def _steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "authz_probe"]


def _run(profile):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/doc?id=7", "confidence": 0.8}]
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


def test_generates_authz_probe_when_identities_enabled(authz_enabled):
    probes = _steps(_run("normal"))
    assert probes
    assert probes[0]["params"]["url"] == "http://example.com/doc?id=7"


def test_no_authz_probe_without_identities_flag(monkeypatch):
    monkeypatch.delenv("SAGE_AUTHZ_ENABLED", raising=False)
    assert _steps(_run("exploit")) == []


def test_no_authz_probe_in_safe_profile(authz_enabled):
    assert _steps(_run("safe")) == []
