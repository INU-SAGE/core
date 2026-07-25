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
