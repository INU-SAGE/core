"""Step ordering: a path the target named outranks one the bootstrap plan guessed."""

from __future__ import annotations

from sage.core.plan_executor import _step_priority


def _guess(path):
    return {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": path}, "time_based": True}


def _discovered(url):
    return {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "url": url},
        "time_based": True,
        "planner_source": "heuristic",
    }


def _root():
    return {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "url": "http://example.com"}, "time_based": True}


def test_discovered_endpoint_outranks_a_bootstrap_path_guess():
    assert _step_priority(_discovered("http://example.com/page")) < _step_priority(_guess("/robots.txt"))


def test_the_root_request_is_not_demoted_with_the_guesses():
    """Demoting it too would let the recon tools run before the target was ever fetched."""
    assert _step_priority(_root()) < _step_priority(_guess("/openapi.json"))


def test_probes_still_outrank_every_http_request():
    probe = {"tool": "dom_xss_probe", "target": "http://example.com", "params": {}}
    assert _step_priority(probe) < _step_priority(_discovered("http://example.com/page"))
