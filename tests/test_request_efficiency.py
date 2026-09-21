"""
Created: 2026-09-21 22:35 KST
Purpose: Guard SAGE's low-noise discovery, SQL probe routing, and HTTP attribution behavior.
Inputs/Outputs: Uses in-memory plans and fake HTTP responses; asserts pruning and request counts.
Dependencies: pytest and existing SAGE planner/execution modules.
"""

from collections import deque

from sage.core.adaptive_sql import adaptive_boolean_pairs
from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.plan_executor import (
    ExecState,
    _openapi_surface_found,
    _redundant_after_openapi,
)
from sage.core.execution_pruning import ConfirmationPruner
from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.planner_payloads import differential_probe_params_at, probe_priority
from sage.core.planner_steps import step_signature
from sage.core.sql_payloads import generate_boolean_pairs
from sage.execution.http_runner import HTTPRunner


def test_bootstrap_prioritizes_openapi_before_directory_bruteforce():
    plan = AdaptivePlannerSelfCorrection().bootstrap_plan(
        "http://localhost:5001", scan_mode="quick"
    )
    tools = [str(step.get("tool")) for step in plan]
    openapi_index = next(
        index
        for index, step in enumerate(plan)
        if (step.get("params") or {}).get("path") == "/openapi.json"
    )
    assert openapi_index < tools.index("dir_brute")


def test_openapi_prunes_broad_and_duplicate_spec_discovery():
    dir_step = {"tool": "dir_brute", "target": "http://example.com", "params": {}}
    spec_step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "path": "/swagger.json"},
    }
    api_step = {
        "tool": "http_request",
        "target": "http://example.com/jobs",
        "params": {"method": "POST", "url": "http://example.com/jobs"},
    }
    state = ExecState(
        plan=deque([dir_step, spec_step, api_step]),
        run_logs=[],
        pending_tools={"dir_brute", "http_request"},
        pending_step_signatures={step_signature(step) for step in (dir_step, spec_step, api_step)},
    )
    pruner = ConfirmationPruner(
        state=state,
        stop_on_confirmed=False,
        targeted_families=set(),
        step_signature=step_signature,
    )
    metrics: dict[str, int] = {}

    assert _openapi_surface_found(
        [{"type": "form", "source": "openapi", "value": "{}"}]
    )
    removed = pruner.prune_where(
        _redundant_after_openapi,
        queued_at={id(step): 0.0 for step in (dir_step, spec_step, api_step)},
        add_metric=lambda name, value: metrics.__setitem__(name, value),
        metric_name="discovery_steps_pruned",
    )

    assert removed == 2
    assert list(state.plan) == [api_step]
    assert metrics["discovery_steps_pruned"] == 2


def test_initial_plan_deduplicates_equivalent_http_requests():
    orchestrator = SAGECoreOrchestrator()
    steps = [
        {
            "tool": "http_request",
            "target": "http://example.com",
            "params": {"method": "GET", "path": "/openapi.json"},
        },
        {
            "tool": "http_request",
            "target": "http://example.com",
            "params": {"method": "GET", "url": "http://example.com/openapi.json"},
        },
    ]
    assert orchestrator._dedupe_plan(steps) == [steps[0]]


def test_sql_probe_prefers_sql_shaped_fields_and_avoids_redirect_fields():
    assert probe_priority(
        "differential_probe", {"param": "job_type", "baseline_value": "sage"}, set()
    ) > 1
    assert probe_priority(
        "differential_probe", {"param": "url", "baseline_value": "http://127.0.0.1/"}, set()
    ) == 0
    assert probe_priority(
        "differential_probe", {"param": "opaque", "baseline_value": "sage"}, set()
    ) == 1
    assert probe_priority(
        "differential_probe", {"param": "url", "baseline_value": "http://127.0.0.1/"}, {"sqli"}
    ) == 100


def test_sql_probe_uses_one_parser_probe_and_evasion_first():
    params = differential_probe_params_at(
        "http://example.com/jobs", "job_type", "json", "sage", "POST"
    )
    assert params["payloads"] == ["sage'"]
    assert params["max_sql_variants"] == 6

    pairs = generate_boolean_pairs("sage", limit=6)
    adapted = adaptive_boolean_pairs(
        pairs, signals=["status=500; blocked=False; dialect=unknown"], limit=6
    )
    assert adapted[0]["lineage"]["strategy"] == "mixed_case_keywords"
    assert " oR " in adapted[0]["true"]


class _Response:
    status_code = 200
    text = "{}"
    url = "http://example.com/health?secret=not-recorded"
    headers = {"Content-Type": "application/json"}
    cookies = []

    def close(self):
        return None


def test_http_runner_attributes_requests_without_query_or_body_data():
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            return _Response()

    runner.sessions["http://example.com"] = _Session()
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com/health",
            "params": {
                "method": "GET",
                "url": "http://example.com/health?secret=not-recorded",
            },
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["http_requests"] == 1
    assert runner.request_breakdown() == {"http_request|GET|/health": 1}
