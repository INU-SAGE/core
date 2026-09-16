"""Deterministic sibling-resource discovery: reaching basket/orders/etc. next to a
discovered products/users-style API root, without an LLM or an active payload."""

from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _urls(steps):
    urls = set()
    for step in steps:
        params = step.get("params", {})
        urls.add(params.get("url") or params.get("path") or step.get("target"))
    return urls


def _run_with_endpoint(monkeypatch, endpoint_value, *, offline=True):
    if offline:
        monkeypatch.setenv("SAGE_OFFLINE_MODE", "1")
    else:
        monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": endpoint_value, "confidence": 0.8}]
    return planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )


def test_api_collection_root_seeds_sibling_resource_gets(monkeypatch):
    # The existing per-call http/form step budget bounds how many of the ~13 sibling
    # candidates fit in one self_correct call - that's expected (stays bounded, no
    # explosion); the point is that at least a real commerce sibling (basket) shows up
    # next to the discovered products root, which never happened before this change.
    steps = _run_with_endpoint(monkeypatch, "http://example.com/api/products")
    urls = _urls(steps)
    assert "http://example.com/api/basket" in urls
    # never re-guesses the discovered root as its own sibling
    assert not any(str(u).endswith("/api/products/products") for u in urls)


def test_infrastructure_roots_are_not_treated_as_resources(monkeypatch):
    steps = _run_with_endpoint(monkeypatch, "http://example.com/api/swagger")
    urls = _urls(steps)
    assert "http://example.com/api/basket" not in urls


def test_deeper_paths_and_query_strings_are_not_treated_as_collection_roots(monkeypatch):
    steps = _run_with_endpoint(monkeypatch, "http://example.com/api/products/7")
    urls = _urls(steps)
    assert "http://example.com/api/basket" not in urls

    steps = _run_with_endpoint(monkeypatch, "http://example.com/api/products?q=apple")
    urls = _urls(steps)
    assert "http://example.com/api/basket" not in urls


def test_sibling_followups_are_plain_gets_no_payload(monkeypatch):
    steps = _run_with_endpoint(monkeypatch, "http://example.com/api/products")
    for step in steps:
        params = step.get("params", {})
        if params.get("url") == "http://example.com/api/basket":
            assert params.get("method", "GET") == "GET"
            assert "params" not in params or not params.get("params")


def test_sibling_followups_run_under_passive_only_with_no_llm(monkeypatch):
    # This is the whole point: reach basket/orders/etc. without paying for an LLM call or
    # an active probe - so it must survive --passive-only (which forces --offline too).
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    monkeypatch.setenv("SAGE_OFFLINE_MODE", "1")
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/api/products", "confidence": 0.8}]
    steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )
    assert "http://example.com/api/basket" in _urls(steps)
