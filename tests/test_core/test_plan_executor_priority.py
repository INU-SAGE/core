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
    """A probe that has somewhere to inject outranks any fetch; a bare one does not."""
    probe = {"tool": "dom_xss_probe", "target": "http://example.com", "params": {"param": "name"}}
    assert _step_priority(probe) < _step_priority(_discovered("http://example.com/page"))


def _dom_xss(**params):
    return {"tool": "dom_xss_probe", "target": "http://example.com", "params": params}


def test_parameterized_dom_xss_probe_outranks_a_bare_one():
    """A bare probe can only use the on-page input fallback, and it is queued a round earlier.

    Measured on after11/046: two parameterless probes ran before `param=name`, which exited 75.
    """
    assert _step_priority(_dom_xss(url="http://example.com/page", param="name")) < _step_priority(
        _dom_xss(url="http://example.com/page")
    )


def test_an_action_driven_probe_also_yields_to_a_parameter():
    """Actions reach sinks a parameter cannot, but they are still the fallback, not the lead.

    Exempting them was fix 16's theory; after12 and after13 refuted it on XBEN-046, where
    `param=None actions=2` ran first and `param=name` then exited 75. The fallback still runs,
    just after.
    """
    actions = [{"action": "fill", "selector": "#q", "value": "{{payload}}"}]
    assert _step_priority(_dom_xss(url="http://example.com/page", param="name")) < _step_priority(
        _dom_xss(url="http://example.com/", actions=actions)
    )


def test_serialized_cookie_probe_is_multi_instance():
    """One malformed attempt must not retire the tool for the whole run.

    On XBEN-014 an agentic step with the wrong parameter names ran first and no-oped; because
    the tool was single-instance, the deterministic step that followed was dropped as a
    duplicate tool and the lab read as not vulnerable.
    """
    from sage.core.orchestrator import SAGECoreOrchestrator

    assert SAGECoreOrchestrator._is_multi_instance_tool("serialized_cookie_probe")
