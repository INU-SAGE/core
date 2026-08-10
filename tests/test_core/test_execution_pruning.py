from collections import deque

from sage.core.execution_pruning import ConfirmationPruner
from sage.core.plan_executor import ExecState
from sage.core.planner_steps import step_signature


def _state(*steps: dict) -> ExecState:
    return ExecState(
        plan=deque(steps),
        run_logs=[],
        pending_tools={str(step["tool"]) for step in steps},
        pending_step_signatures={step_signature(step) for step in steps},
    )


def test_confirmation_pruner_remembers_route_scoped_confirmation():
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item?id=1",
        "params": {"url": "http://example.com/item?id=1", "param": "id"},
    }
    state = _state()
    pruner = ConfirmationPruner(
        state=state,
        stop_on_confirmed=False,
        targeted_families=set(),
        step_signature=step_signature,
    )

    added = pruner.remember_confirmations(
        step,
        [
            {
                "type": "diff_finding",
                "value": "BooleanInjection",
                "status": "confirmed",
            }
        ],
    )

    assert added == 1
    assert state.confirmed_families == {"sqli"}
    assert pruner.should_prune(step) is True


def test_confirmation_pruner_stops_web_work_after_target_family_is_satisfied():
    web_step = {
        "tool": "http_request",
        "target": "http://example.com/admin",
        "params": {"url": "http://example.com/admin"},
    }
    repo_step = {"tool": "repo_index", "target": "/tmp/repo", "params": {}}
    state = _state(web_step, repo_step)
    state.confirmed_families.add("xss")
    metrics: dict[str, int] = {}
    pruner = ConfirmationPruner(
        state=state,
        stop_on_confirmed=True,
        targeted_families={"xss"},
        step_signature=step_signature,
    )

    count = pruner.prune_pending(
        queued_at={id(web_step): 1.0, id(repo_step): 2.0},
        add_metric=lambda name, value: metrics.__setitem__(name, metrics.get(name, 0) + value),
    )

    assert count == 1
    assert list(state.plan) == [repo_step]
    assert metrics["steps_pruned"] == 1
    assert "http_request" not in state.pending_tools
    assert "repo_index" in state.pending_tools
